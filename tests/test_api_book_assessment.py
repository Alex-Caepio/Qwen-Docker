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

from tests.assessment_test_helpers import local_http_server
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
            if isinstance(payload, list):
                return Response(status=400, body=b'{"errors":[{"message":"batching disabled"}]}')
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
    assert result["requests"] == len(fake_http) == 5
    assert {item["rule"] for item in result["findings"]} == {
        "api.sensitive-fields", "api.graphql-introspection"
    }
    assert "hidden-value" not in json.dumps(result)
    assert "hidden-token" not in json.dumps(result)
    assert all(call.full_url == URL for call in fake_http)
    assert all(call.headers["Authorization"] == "Bearer hidden-token" for call in fake_http)


def test_graphql_post_and_get_work_without_mutation_grant_and_honor_optional_targets(fake_http):
    # GraphQL POST works with empty SCOPE.md and target-only SCOPE (no ## Разрешённые изменения required)
    result_no_scope = run_api_assessment({"url": URL, "checks": ["graphql_schema"]}, "")
    assert result_no_scope["requests"] == len(fake_http) == 4
    assert fake_http[0].get_method() == "POST"
    assert result_no_scope["findings"][0]["rule"] == "api.graphql-introspection"

    fake_http.clear()
    result_get = run_api_assessment(
        {"url": URL, "checks": ["graphql_schema"], "request_method": "GET"},
        SCOPE,
    )
    assert result_get["requests"] == len(fake_http) == 3
    assert all(call.get_method() == "GET" for call in fake_http)
    assert result_get["findings"][0]["rule"] == "api.graphql-introspection"

    # Optional ## allowed targets still enforces allowlist when populated
    english_targets = f"## allowed targets\n- {URL}?tenant=acme\n"
    with pytest.raises(AssessmentInputError, match="Разрешённые цели"):
        run_api_assessment(
            {"url": f"{URL}?id=5&tenant=other", "checks": ["graphql_schema"]},
            english_targets,
        )
    result_post = run_api_assessment(
        {"url": f"{URL}?id=5&tenant=acme", "checks": ["graphql_schema"]},
        english_targets,
    )
    assert result_post["requests"] == 4
    assert len(fake_http) == 7
    assert fake_http[3].get_method() == "POST"
    assert result_post["findings"][0]["rule"] == "api.graphql-introspection"


def test_nosql_probe_works_without_mutation_grant_and_preserves_other_fields(fake_http):
    body = '{"filter":{"name":"test"},"safe":"unchanged"}'
    data = {"url": URL, "checks": ["nosql_operator"], "json_body": body, "field": "filter.name"}
    result = run_api_assessment(data, SCOPE)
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
        {"url": URL, "checks": ["mass_assignment"], "json_body": "[]", "readback_url": READBACK},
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
    assert result["requests"] == len(fake_http) == api_assessment.MAX_API_REQUESTS == 16
    assert len(result["results"]) == len(api_assessment.API_CHECKS)
    for item in result["results"]:
        diag = item["diagnostics"]
        assert set(diag.keys()) >= {"method", "path", "status", "content_type", "bytes", "duration_ms", "owasp_api", "cwe"}
        if item["scenario"] == "mass_assignment":
            assert diag["path"] == "/api/items/test-1"
            assert diag["method"] == "GET"
        else:
            assert diag["path"] == "/api/items"


def test_controller_uses_current_scope_for_api_mode(tmp_path, fake_http):
    controller = AppController(base_dir=tmp_path, token="api-test-token")
    try:
        payload = {"mode": "api", "url": URL, "checks": ["json_exposure"], "authorization": "Bearer tok"}
        # Missing SCOPE.md permits public target by default
        status_default, result_default = controller.run_http_assessment(payload)
        assert status_default == 200
        assert result_default["requests"] == 1
        assert len(fake_http) == 1

        # Populated ## Разрешённые цели rejects mismatched target before network
        controller.scope_path.write_text(
            "## Разрешённые цели\n- https://other.example.org/\n", encoding="utf-8"
        )
        status, _ = controller.run_http_assessment(payload)
        assert status == 400
        assert len(fake_http) == 1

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
    res_post = run_api_assessment({"url": URL, "checks": ["jwt_none"], "raw_request": raw_post}, SCOPE)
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
    if code == 429:
        for item in result["results"]:
            if item["scenario"] == "rate_limit":
                assert item["status"] == "clear"
            else:
                assert item["status"] == "inconclusive"
    else:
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
    from http.server import BaseHTTPRequestHandler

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

    with local_http_server(Handler) as (_server, base, _port):
        local_url = f"{base}/api/items"
        res = run_api_assessment(
            {"url": local_url, "checks": ["json_exposure"], "authorization": "Bearer tok"},
            f"## Разрешённые цели\n- {local_url}\n",
        )
        assert res["requests"] == 1
        assert res["findings"][0]["rule"] == "api.sensitive-fields"
        assert "secret" not in json.dumps(res)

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


def test_mass_assignment_put_patch_nested_envelope_location_extra_and_cleanup(monkeypatch):
    calls = []
    store = {"profile": {"bio": "hi"}, "role": "user"}

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            m = request.get_method()
            path = request.full_url.split("://", 1)[1].split("/", 1)[1]
            if m in ("POST", "PUT", "PATCH"):
                payload = json.loads(request.data)
                if "profile" in payload and isinstance(payload["profile"], dict):
                    store["profile"].update(payload["profile"])
                if "role" in payload:
                    store["role"] = payload["role"]
                if "qwen_audit_marker" in payload:
                    store["qwen_audit_marker"] = payload["qwen_audit_marker"]
                if m == "POST" and path.endswith("/create"):
                    return Response(status=201, body=b"{}")
                if m == "POST":
                    return Response(body=json.dumps({"data": store}).encode())
                return Response(status=204, body=b"")
            if m == "GET":
                return Response(body=json.dumps({"result": store}).encode())
            if m == "DELETE":
                store.pop("qwen_audit_marker", None)
                return Response(status=204, body=b"")
            return Response(status=404, body=b"{}")

    class LocResponse(Response):
        def __init__(self, status=201, body=b"{}", location=""):
            super().__init__(status=status, body=body)
            if location:
                self.headers["Location"] = location

    class LocClient(Client):
        def open(self, request, timeout):
            calls.append(request)
            m = request.get_method()
            if m == "POST":
                payload = json.loads(request.data)
                store["qwen_audit_marker"] = payload.get("qwen_audit_marker")
                return LocResponse(status=201, body=b"", location="/api/items/99")
            if m == "GET" and request.full_url.endswith("/api/items/99"):
                return Response(body=json.dumps({"item": {"qwen_audit_marker": store.get("qwen_audit_marker")}}).encode())
            if m == "DELETE" and request.full_url.endswith("/api/items/99"):
                store.pop("qwen_audit_marker", None)
                return Response(status=204, body=b"")
            return Response(status=404, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    scope_items = "## Разрешённые цели\n- https://staging.example.org/api/\n## Разрешённые изменения\n- https://staging.example.org/api/items\n- https://staging.example.org/api/items/99\n"

    # 1. PATCH with nested dot-path field + extra_fields + automatic GET readback + cleanup revert
    res_patch = run_api_assessment(
        {
            "url": URL,
            "request_method": "PATCH",
            "checks": ["mass_assignment"],
            "json_body": '{"profile":{"bio":"hi"},"role":"user"}',
            "field": "profile.audit_tag",
            "extra_fields": {"role": "admin"},
            "cleanup": True,
        },
        scope_items,
    )
    assert res_patch["method"] == "PATCH"
    assert res_patch["requests"] == 3  # PATCH + auto GET + cleanup PATCH
    assert calls[0].get_method() == "PATCH"
    assert calls[1].get_method() == "GET"
    assert calls[2].get_method() == "PATCH"
    assert json.loads(calls[2].data) == {"profile": {"bio": "hi"}, "role": "user"}
    assert res_patch["findings"][0]["rule"] == "api.mass-assignment"
    assert "profile.audit_tag" in res_patch["findings"][0]["evidence"]
    assert "role" in res_patch["findings"][0]["evidence"]
    assert "admin" not in json.dumps(res_patch)

    # 2. Automatic detection directly from POST wrapped envelope ("data") without readback_url
    calls.clear()
    res_env = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "checks": ["mass_assignment"],
            "json_body": '{"name":"test"}',
            "extra_fields": True,
        },
        scope_items,
    )
    assert res_env["requests"] == 1
    assert res_env["findings"][0]["rule"] == "api.mass-assignment"

    # 3. 201 Location automatic readback + DELETE cleanup
    @contextmanager
    def loc_opener():
        yield LocClient()

    calls.clear()
    monkeypatch.setattr(api_assessment, "_opener", loc_opener)
    res_loc = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "checks": ["mass_assignment"],
            "json_body": '{"name":"test"}',
            "cleanup": True,
        },
        scope_items,
    )
    assert res_loc["requests"] == 3
    assert [c.get_method() for c in calls] == ["POST", "GET", "DELETE"]
    assert calls[1].full_url == "https://staging.example.org/api/items/99"
    assert calls[2].full_url == "https://staging.example.org/api/items/99"
    assert res_loc["findings"][0]["rule"] == "api.mass-assignment"


def test_json_exposure_normalized_keys_deep_arrays_empty_filtering_and_debug_leaks(monkeypatch):
    mode = {"kind": "camel_and_empty"}

    class Client:
        def open(self, request, timeout):
            if mode["kind"] == "camel_and_empty":
                items = [{"id": i} for i in range(20)]
                items.append({
                    "id": 20,
                    "passwordHash": "h123",
                    "apiKey": "",
                    "accessToken": None,
                    "refreshToken": "   ",
                    "secretKey": False,
                    "mfaSecret": "TOTP-SECRET",
                    "totpSecret": "   ",
                    "creditCard": "4111-secret",
                    "cardNumber": None,
                    "dob": "1990-01-01",
                    "salary": 150000,
                    "ssn": "123-45-6789",
                })
                return Response(body=json.dumps({"records": items}).encode())
            if mode["kind"] == "debug_500":
                return Response(
                    status=500,
                    body=b'{"error":"fail","stacktrace":"Traceback (most recent call last):\\n  File \\"/app/main.py\\", line 42\\nValueError: secret-db-pass"}',
                )
            if mode["kind"] == "debug_400_text":
                return Response(
                    status=400,
                    content_type="text/plain",
                    body=b"Fatal error: Uncaught Exception in /var/www/index.php on line 18",
                )
            return Response(status=200, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    res_camel = run_api_assessment(
        {"url": URL, "checks": ["json_exposure"], "request_method": "PUT", "body": '{"x":1}', "parameter_location": "json"},
        MUTATION_SCOPE,
    )
    assert res_camel["findings"][0]["rule"] == "api.sensitive-fields"
    ev = res_camel["findings"][0]["evidence"]
    for present in ("passwordhash", "mfasecret", "creditcard", "dob", "salary", "ssn"):
        assert present in ev
    for ignored in ("apikey", "accesstoken", "refreshtoken", "secretkey", "totpsecret", "cardnumber"):
        assert ignored not in ev
    for secret_val in ("h123", "TOTP-SECRET", "4111-secret", "1990-01-01", "150000", "123-45-6789"):
        assert secret_val not in json.dumps(res_camel)

    mode["kind"] = "debug_500"
    res_dbg500 = run_api_assessment({"url": URL, "checks": ["json_exposure"]}, SCOPE)
    assert res_dbg500["results"][0]["status"] == "finding"
    assert res_dbg500["findings"][0]["rule"] == "api.debug-error"
    assert "secret-db-pass" not in json.dumps(res_dbg500)

    mode["kind"] = "debug_400_text"
    res_dbg400 = run_api_assessment({"url": URL, "checks": ["json_exposure"]}, SCOPE)
    assert res_dbg400["results"][0]["status"] == "finding"
    assert res_dbg400["findings"][0]["rule"] == "api.debug-error"
    assert "/var/www/index.php" not in json.dumps(res_dbg400)


def test_graphql_type_fallback_suggestions_and_batching(monkeypatch):
    mode = {"block_alias": False}

    class Client:
        def open(self, request, timeout):
            payload = json.loads(request.data)
            if isinstance(payload, list):
                return Response(body=json.dumps([{"data": {"__typename": "Query"}} for _ in payload]).encode())
            q = payload.get("query", "")
            if "__schema" in q:
                return Response(body=b'{"errors":[{"message":"__schema disabled"}]}')
            if "__type(" in q:
                return Response(body=b'{"data":{"__type":{"name":"Query","fields":[{"name":"users"}]}}}')
            if "qwenAuditInvalidField" in q:
                return Response(body=b'{"errors":[{"message":"Cannot query field \\"x\\". Did you mean \\"users\\"?"}]}')
            if "a1:" in q:
                if mode["block_alias"]:
                    return Response(status=400, body=b'{"errors":[{"message":"aliases disabled"}]}')
                return Response(body=json.dumps({"data": {f"a{i}": "Query" for i in range(1, 13)}}).encode())
            return Response(status=400, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    res = run_api_assessment({"url": URL, "checks": ["graphql_schema"]}, MUTATION_SCOPE)
    rules = {item["rule"] for item in res["findings"]}
    assert rules == {
        "api.graphql-introspection",
        "api.graphql-suggestions",
        "api.graphql-batching",
    }
    assert res["requests"] == 4

    mode["block_alias"] = True
    res_arr = run_api_assessment({"url": URL, "checks": ["graphql_schema"]}, MUTATION_SCOPE)
    assert res_arr["requests"] == 5
    assert "api.graphql-batching" in {item["rule"] for item in res_arr["findings"]}


def test_rate_limit_burst_headers_429_and_pagination_probe(monkeypatch):
    mode = {"kind": "missing"}
    calls = []

    class RespWithHeaders(Response):
        def __init__(self, status=200, body=b"{}", extra_headers=None):
            super().__init__(status=status, body=body)
            for k, v in (extra_headers or {}).items():
                self.headers[k] = v

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if mode["kind"] == "missing":
                return RespWithHeaders(200, b'{"items":[]}')
            if mode["kind"] == "headers_ok":
                return RespWithHeaders(200, b'{"items":[]}', {"X-RateLimit-Remaining": "99"})
            if mode["kind"] == "burst_429":
                return RespWithHeaders(429 if len(calls) >= 3 else 200, b'{"ok":true}')
            if mode["kind"] == "unbounded_pag":
                if "limit=10000" in request.full_url:
                    return RespWithHeaders(
                        200,
                        json.dumps({"items": [{"id": i} for i in range(150)]}).encode(),
                        {"X-RateLimit-Limit": "100"},
                    )
                return RespWithHeaders(
                    200,
                    json.dumps({"items": [{"id": i} for i in range(5)]}).encode(),
                    {"X-RateLimit-Limit": "100"},
                )
            return RespWithHeaders(200, b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    res_missing = run_api_assessment({"url": URL, "checks": ["rate_limit"]}, SCOPE)
    assert res_missing["requests"] == 4
    assert all(c.get_method() == "GET" for c in calls)
    assert res_missing["findings"][0]["rule"] == "api.rate-limit-missing"

    calls.clear()
    mode["kind"] = "headers_ok"
    res_ok = run_api_assessment({"url": URL, "checks": ["rate_limit"]}, SCOPE)
    assert res_ok["requests"] == 4
    assert res_ok["findings"] == []
    assert res_ok["results"][0]["status"] == "clear"

    calls.clear()
    mode["kind"] = "burst_429"
    res_429 = run_api_assessment({"url": URL, "checks": ["rate_limit"]}, SCOPE)
    assert res_429["requests"] == 3
    assert res_429["findings"] == []
    assert res_429["results"][0]["status"] == "clear"

    calls.clear()
    mode["kind"] = "unbounded_pag"
    pag_url = f"{URL}?limit=5"
    res_pag = run_api_assessment(
        {"url": pag_url, "checks": ["rate_limit"]},
        f"## Разрешённые цели\n- {URL}\n",
    )
    assert res_pag["requests"] == 5
    assert res_pag["findings"][0]["rule"] == "api.rate-limit-missing"
    assert "limit=10000" in res_pag["findings"][0]["evidence"]


def test_ssrf_probe_is_strictly_in_scope_and_differential(monkeypatch):
    calls = []
    mode = {"kind": "vuln"}

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if request.data:
                val = json.loads(request.data).get("webhook", "")
            else:
                from urllib.parse import parse_qs, urlsplit
                val = parse_qs(urlsplit(request.full_url).query).get("url", [""])[0]
            if mode["kind"] == "ignores":
                return Response(status=200, body=b'{"ok":true}')
            if val.startswith("https://staging.example.org"):
                return Response(status=200, body=b'{"fetched":true}')
            return Response(status=400, body=b'{"error":"unsupported scheme"}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    with pytest.raises(AssessmentInputError, match="ssrf_probe"):
        run_api_assessment({"url": URL, "checks": ["ssrf_probe"]}, SCOPE)
    assert calls == []

    # Vulnerable URL parameter (GET)
    res_get = run_api_assessment(
        {"url": f"{URL}?url=https://staging.example.org/ok", "checks": ["ssrf_probe"]},
        SCOPE,
    )
    assert res_get["requests"] == 2
    assert res_get["findings"][0]["rule"] == "api.ssrf-surface"
    # Ensure NO private/metadata/external host was sent in payloads
    sent_urls = " ".join(c.full_url for c in calls)
    for forbidden in ("169.254.169.254", "127.0.0.1", "10.0.0.", "localhost"):
        assert forbidden not in sent_urls

    # POST JSON SSRF field requires mutation grant and detects differential
    calls.clear()
    res_post = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "checks": ["ssrf_probe"],
            "json_body": '{"webhook":"https://staging.example.org/cb"}',
            "field": "webhook",
        },
        MUTATION_SCOPE,
    )
    assert res_post["requests"] == 2
    assert res_post["findings"][0]["rule"] == "api.ssrf-surface"

    # Endpoint ignoring param produces no false positive
    calls.clear()
    mode["kind"] = "ignores"
    res_clear = run_api_assessment(
        {"url": URL, "checks": ["ssrf_probe"], "parameter": "url"},
        SCOPE,
    )
    assert res_clear["findings"] == []
    assert res_clear["results"][0]["status"] == "clear"


def test_openapi_parser_yaml_subset_discovery_drift_and_undocumented_fields(monkeypatch):
    from qwen_ui_server import openapi_assessment

    yaml_spec = """
openapi: 3.0.3
info:
  title: Inventory API
  version: "1.0.0"
servers:
  - url: https://staging.example.org/api/v1
paths:
  /items:
    get:
      summary: List items
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Item"
    post:
      summary: Create item
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
                meta:
                  type: object
      responses:
        "201":
          description: created
components:
  schemas:
    Item:
      type: object
      properties:
        id:
          type: integer
        name:
          type: string
        metadata:
          type: object
"""
    # Verify pure-stdlib YAML-subset parser works even without PyYAML installed
    monkeypatch.setattr(openapi_assessment, "_pyyaml", None)
    parsed = openapi_assessment.parse_openapi_spec(yaml_spec)
    assert parsed["format"] == "openapi3"
    assert parsed["spec_summary"]["endpoint_count"] == 2
    get_ep = next(ep for ep in parsed["endpoints"] if ep["method"] == "GET")
    assert get_ep["url"] == "https://staging.example.org/api/v1/items"
    assert get_ep["response_fields"] == ["id", "metadata", "name"]
    post_ep = next(ep for ep in parsed["endpoints"] if ep["method"] == "POST")
    assert json.loads(post_ep["sample_body"]) == {"name": "example", "meta": {}}

    # Reject tabs, oversized specs, and YAML alias bombs
    with pytest.raises(AssessmentInputError):
        openapi_assessment.parse_openapi_spec("openapi: 3.0.0\n\tinfo:\n")
    with pytest.raises(AssessmentInputError):
        openapi_assessment.parse_openapi_spec("x" * (openapi_assessment.MAX_OPENAPI_BYTES + 10))
    with pytest.raises(AssessmentInputError):
        openapi_assessment.parse_openapi_spec("openapi: 3.0.0\npaths: {}\nx:\n" + ("  - *alias\n" * 70))

    # Live openapi_inventory: auto-discover /openapi.json + detect drift + detect undocumented BOPLA fields
    openapi_json = json.dumps({
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1.0.0"},
        "servers": [{"url": "https://staging.example.org/api/v1"}],
        "paths": {
            "/items": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "integer"},
                                            "name": {"type": "string"},
                                            "metadata": {"type": "object"},
                                        },
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }).encode()

    class Client:
        def open(self, request, timeout):
            if request.full_url.endswith("/openapi.json"):
                return Response(body=openapi_json)
            if request.full_url.endswith("/api/v1/items"):
                return Response(body=b'{"id":1,"name":"widget","metadata":{"trace":"ok"},"passwordHash":"secret123","internalNote":"hidden"}')
            if request.full_url.endswith("/api/v2/items"):
                return Response(body=b'{"id":1}')
            return Response(status=404, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    root_scope = "## Разрешённые цели\n- https://staging.example.org/\n"

    # 1. Undocumented fields detected (metadata.trace allowed because metadata is untyped object!)
    res_undoc = run_api_assessment(
        {"url": "https://staging.example.org/api/v1/items", "checks": ["openapi_inventory"]},
        root_scope,
    )
    rules_undoc = {f["rule"] for f in res_undoc["findings"]}
    assert rules_undoc == {"api.openapi-exposed", "api.undocumented-fields"}
    ev_undoc = next(f["evidence"] for f in res_undoc["findings"] if f["rule"] == "api.undocumented-fields")
    assert "passwordHash" in ev_undoc and "internalNote" in ev_undoc
    assert "metadata.trace" not in ev_undoc
    assert "secret123" not in json.dumps(res_undoc)
    assert res_undoc["spec_summary"]["endpoint_count"] == 1

    # 2. Version drift detected (/v2 vs /v1 in pasted YAML spec)
    res_drift = run_api_assessment(
        {
            "url": "https://staging.example.org/api/v2/items",
            "checks": ["openapi_inventory"],
            "openapi_spec": yaml_spec,
        },
        root_scope,
    )
    assert any(f["rule"] == "api.openapi-drift" for f in res_drift["findings"])


def test_setup_request_extract_substitution_and_traversal_block(monkeypatch):
    calls = []
    mode = {"extract_val": "42"}

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if request.full_url.endswith("/api/items") and request.get_method() == "POST":
                return Response(status=201, body=json.dumps({"data": {"id": mode["extract_val"]}}).encode())
            if request.full_url.endswith("/api/items/42") and request.get_method() == "PATCH":
                payload = json.loads(request.data)
                return Response(body=json.dumps({"id": payload["id"], "qwen_audit_marker": payload.get("qwen_audit_marker")}).encode())
            return Response(status=404, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/api/\n"

    # Optional ## Разрешённые цели still rejects setup_request outside populated allowlist
    with pytest.raises(AssessmentInputError, match="Разрешённые цели"):
        run_api_assessment(
            {
                "url": "https://staging.example.org/api/items/{{item_id}}",
                "request_method": "PATCH",
                "checks": ["mass_assignment"],
                "json_body": '{"id":"{{item_id}}","name":"ok"}',
                "setup_request": {
                    "url": "https://staging.example.org/other/items",
                    "request_method": "POST",
                    "body": '{"name":"seed"}',
                    "extract": {"item_id": "data.id"},
                },
            },
            scope,
        )
    assert calls == []

    # Mutating setup_request + PATCH target succeed without ## Разрешённые изменения
    res = run_api_assessment(
        {
            "url": "https://staging.example.org/api/items/{{item_id}}",
            "request_method": "PATCH",
            "checks": ["mass_assignment"],
            "json_body": '{"id":"{{item_id}}","name":"ok"}',
            "authorization": "Bearer tok",
            "setup_request": {
                "url": "https://staging.example.org/api/items",
                "request_method": "POST",
                "body": '{"name":"seed"}',
                "extract": {"item_id": "data.id"},
            },
        },
        scope,
    )
    assert res["requests"] == 2
    assert calls[0].full_url == "https://staging.example.org/api/items"
    assert calls[1].full_url == "https://staging.example.org/api/items/42"
    assert json.loads(calls[1].data)["id"] == "42"
    assert res["findings"][0]["rule"] == "api.mass-assignment"

    # Server returning path traversal value cannot escape into out-of-scope URL
    calls.clear()
    mode["extract_val"] = "../../admin"
    res_trav = run_api_assessment(
        {
            "url": "https://staging.example.org/api/items/{{item_id}}",
            "checks": ["json_exposure"],
            "setup_request": {
                "url": "https://staging.example.org/api/items",
                "request_method": "POST",
                "body": '{"name":"seed"}',
                "extract": {"item_id": "data.id"},
            },
        },
        scope,
    )
    # URL-quoted "%2E%2E%2F" still gets rejected or stayed inside /api/items/%2E%2E...; never hits /admin!
    assert all("/admin" not in c.full_url for c in calls)
    assert res_trav["requests"] == 2 or res_trav["results"][0]["status"] == "error"


def test_max_api_requests_hard_cap_enforced_across_heavy_run(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return Response(status=200, body=b'{"ok":true}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/\n## Разрешённые изменения\n- https://staging.example.org/api/items\n"
    res = run_api_assessment(
        {
            "url": URL,
            "checks": list(api_assessment.API_CHECKS),
            "json_body": '{"filter":{"name":"test"}}',
            "field": "filter.name",
            "readback_url": READBACK,
            "authorization": f"Bearer {jwt_token()}",
        },
        scope,
    )
    assert res["requests"] == len(calls) <= api_assessment.MAX_API_REQUESTS
    assert len(res["results"]) == len(api_assessment.API_CHECKS)


def test_api_diagnostics_baseline_diff_owasp_cwe_and_zero_secrets(monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    class Resp(Response):
        def __init__(self, status=200, body=b"{}", headers=None):
            super().__init__(status=status, body=body)
            for k, v in (headers or {}).items():
                self.headers[k] = v

    mode = {"kind": "main"}

    class Client:
        def __init__(self):
            self.seq = 0

        def open(self, request, timeout):
            self.seq += 1
            parsed = urlsplit(request.full_url)
            if parsed.path == "/openapi.json":
                return Resp(body=json.dumps({
                    "openapi": "3.0.3",
                    "info": {"title": "Items", "version": "1.0.0"},
                    "paths": {
                        "/api/items": {
                            "get": {
                                "deprecated": True,
                                "responses": {
                                    "200": {
                                        "description": "ok",
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "properties": {"items": {"type": "array"}},
                                                }
                                            }
                                        },
                                    }
                                },
                            }
                        }
                    },
                }).encode())
            if mode["kind"] == "debug":
                return Resp(status=500, body=b'{"stacktrace":"Traceback (most recent call last):\\nFile \\"/srv/app.py\\", line 1","error":"db-secret"}')
            if parsed.path == "/api/items" and request.get_method() == "GET":
                q = parse_qs(parsed.query)
                if q.get("limit") == ["10000"]:
                    return Resp(body=json.dumps({"items": [{"id": i} for i in range(6)], "page_max": True}).encode())
                if "url" in q and ("qwen_ssrf" in q["url"][0] or q["url"][0].startswith("ftp://")):
                    if q["url"][0].startswith("https://"):
                        return Resp(body=b'{"fetched":true,"target_ok":1}')
                    return Resp(status=400, body=b'{"error":"unsupported scheme","blocked":true}')
                auth = request.headers.get("Authorization", "")
                if not auth:
                    return Resp(status=401, body=b'{"error":"auth required"}')
                h_part = auth.split()[1].split(".")[0]
                h_alg = json.loads(base64.urlsafe_b64decode(h_part + "=" * (-len(h_part) % 4))).get("alg")
                if h_alg == "none":
                    return Resp(body=b'{"account":{"password_hash":"secret-pw-hash"},"items":[{"id":1}]}')
                return Resp(body=b'{"account":{"password_hash":"secret-pw-hash"},"items":[{"id":1}]}')
            payload = json.loads(request.data)
            if isinstance(payload, list):
                return Resp(body=json.dumps([{"data": {"__typename": "Query"}} for _ in payload]).encode())
            if "query" in payload:
                q_text = payload["query"]
                if "__schema" in q_text:
                    return Resp(body=b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
                if "qwenAuditInvalidField" in q_text:
                    return Resp(body=b'{"errors":[{"message":"Cannot query. Did you mean \\"items\\"?"}]}')
                return Resp(status=400, body=b'{"errors":[{"message":"aliases disabled"}]}')
            if payload.get("filter", {}).get("name") == {"$ne": "test"}:
                return Resp(body=b'{"items":[],"empty":true}')
            if "filter" in payload:
                return Resp(body=b'{"items":[{"id":1,"name":"test"}]}')
            return Resp(status=200, body=json.dumps({"data": {"qwen_audit_marker": payload.get("qwen_audit_marker"), "role": payload.get("role")}}).encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    token = jwt_token()
    scope = "## Разрешённые цели\n- https://staging.example.org/\n## Разрешённые изменения\n- https://staging.example.org/api/items\n"

    res_jwt_nosql = run_api_assessment(
        {
            "url": f"{URL}?limit=1&url=https://staging.example.org/ok&secret=topsecret",
            "checks": ["json_exposure", "jwt_none", "nosql_operator", "rate_limit", "ssrf_probe"],
            "json_body": '{"filter":{"name":"test"}}',
            "field": "filter.name",
            "authorization": f"Bearer {token}",
        },
        scope,
    )
    by_sc = {r["scenario"]: r for r in res_jwt_nosql["results"]}
    for r in res_jwt_nosql["results"]:
        diag = r["diagnostics"]
        assert diag["path"] == "/api/items"
        assert "topsecret" not in json.dumps(diag)
        assert diag["owasp_api"] and diag["cwe"]
    assert "baseline_vs_probe" not in by_sc["json_exposure"]["diagnostics"]
    assert by_sc["nosql_operator"]["diagnostics"]["baseline_vs_probe"]["added_keys"] == ["empty"]
    assert by_sc["nosql_operator"]["diagnostics"]["baseline_vs_probe"]["changed_keys"] == ["items"]
    assert by_sc["rate_limit"]["diagnostics"]["baseline_vs_probe"]["added_keys"] == [
        "items[1]",
        "items[2]",
        "items[3]",
        "items[4]",
        "items[5]",
        "page_max",
    ]
    assert by_sc["rate_limit"]["diagnostics"]["baseline_vs_probe"]["changed_keys"] == ["items[0].id"]
    assert by_sc["ssrf_probe"]["diagnostics"]["baseline_vs_probe"]["baseline_status"] == 200
    assert by_sc["ssrf_probe"]["diagnostics"]["baseline_vs_probe"]["probe_status"] == 400
    assert by_sc["ssrf_probe"]["diagnostics"]["baseline_vs_probe"]["added_keys"] == ["blocked", "error"]
    assert by_sc["ssrf_probe"]["diagnostics"]["baseline_vs_probe"]["removed_keys"] == ["fetched", "target_ok"]

    res_rest = run_api_assessment(
        {
            "url": URL,
            "checks": ["graphql_schema", "mass_assignment", "openapi_inventory"],
            "json_body": '{"name":"test"}',
            "extra_fields": {"role": "admin-secret"},
            "authorization": f"Bearer {token}",
        },
        scope,
    )
    all_findings = res_jwt_nosql["findings"] + res_rest["findings"]
    expected_tags = {
        "api.sensitive-fields": ("API3:2023", "CWE-200"),
        "api.jwt-none": ("API2:2023", "CWE-287"),
        "api.nosql-operator": ("API8:2023", "CWE-943"),
        "api.rate-limit-missing": ("API4:2023", "CWE-770"),
        "api.ssrf-surface": ("API7:2023", "CWE-918"),
        "api.graphql-introspection": ("API8:2023", "CWE-200"),
        "api.graphql-suggestions": ("API8:2023", "CWE-209"),
        "api.graphql-batching": ("API4:2023", "CWE-770"),
        "api.mass-assignment": ("API3:2023", "CWE-915"),
        "api.openapi-exposed": ("API9:2023", "CWE-200"),
        "api.openapi-drift": ("API9:2023", "CWE-1059"),
        "api.undocumented-fields": ("API3:2023", "CWE-200"),
    }
    for rule, (exp_owasp, exp_cwe) in expected_tags.items():
        match = next(f for f in all_findings if f["rule"] == rule)
        assert match["owasp_api"] == exp_owasp
        assert match["cwe"] == exp_cwe

    mode["kind"] = "debug"
    res_dbg = run_api_assessment({"url": URL, "checks": ["json_exposure"]}, scope)
    assert res_dbg["findings"][0]["owasp_api"] == "API8:2023"
    assert res_dbg["findings"][0]["cwe"] == "CWE-209"

    for secret in (token, "secret-pw-hash", "topsecret", "admin-secret", "db-secret"):
        assert secret not in json.dumps(res_jwt_nosql)
        assert secret not in json.dumps(res_rest)
        assert secret not in json.dumps(res_dbg)


def test_live_threading_server_api_assessment_all_checks():
    from http.server import BaseHTTPRequestHandler
    from urllib.parse import parse_qs, urlsplit

    token = jwt_token()
    store = {"name": "seed", "role": "user"}

    class LiveApiHandler(BaseHTTPRequestHandler):
        def _send_json(self, status, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path == "/openapi.json":
                self._send_json(200, {
                    "openapi": "3.0.3",
                    "info": {"title": "Live API", "version": "1.0.0"},
                    "paths": {
                        "/api/items": {
                            "get": {
                                "responses": {
                                    "200": {
                                        "description": "ok",
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "properties": {"items": {"type": "array"}},
                                                }
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    },
                })
                return
            if parsed.path == "/api/items":
                q = parse_qs(parsed.query)
                if "url" in q and ("qwen_ssrf" in q["url"][0] or q["url"][0].startswith("ftp://")):
                    if q["url"][0].startswith("http://"):
                        self._send_json(200, {"fetched": True})
                    else:
                        self._send_json(400, {"error": "unsupported scheme"})
                    return
                auth = self.headers.get("Authorization", "")
                if not auth:
                    self._send_json(401, {"error": "unauthorized"})
                    return
                items = [{"id": i} for i in range(120 if q.get("limit") == ["10000"] else 2)]
                self._send_json(200, {"items": items, "account": {"password_hash": "live-secret-pw"}, "data": store})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            parsed = urlsplit(self.path)
            payload = self._read_json()
            if parsed.path == "/graphql":
                q = payload.get("query", "")
                if "__schema" in q:
                    self._send_json(200, {"data": {"__schema": {"queryType": {"name": "Query"}}}})
                elif "qwenAuditInvalidField" in q:
                    self._send_json(200, {"errors": [{"message": 'Did you mean "items"?'}]})
                elif "a1:" in q:
                    self._send_json(200, {"data": {f"a{i}": "Query" for i in range(1, 13)}})
                else:
                    self._send_json(400, {"errors": [{"message": "unknown"}]})
                return
            if parsed.path == "/api/items":
                val = payload.get("filter", {}).get("name")
                if val in ("test", {"$eq": "test"}):
                    self._send_json(200, {"items": [{"id": 1}]})
                elif val == {"$ne": "test"}:
                    self._send_json(200, {"items": []})
                else:
                    self._send_json(400, {"error": "bad"})
                return
            self._send_json(404, {})

        def do_PUT(self):
            payload = self._read_json()
            store.clear()
            store.update(payload)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            return

    with local_http_server(LiveApiHandler) as (_server, base, _port):
        items_url = f"{base}/api/items"
        scope = (
            f"## Разрешённые цели\n- {base}/\n"
            f"## Разрешённые изменения\n- {items_url}\n- {base}/graphql\n"
        )
        res_get_post = run_api_assessment(
            {
                "url": f"{items_url}?limit=2&url={base}/ok",
                "checks": ["json_exposure", "jwt_none", "rate_limit", "ssrf_probe", "openapi_inventory"],
                "authorization": f"Bearer {token}",
            },
            scope,
        )
        rules_1 = {f["rule"] for f in res_get_post["findings"]}
        assert {
            "api.sensitive-fields",
            "api.jwt-none",
            "api.rate-limit-missing",
            "api.ssrf-surface",
            "api.openapi-exposed",
            "api.undocumented-fields",
        } <= rules_1

        res_nosql = run_api_assessment(
            {
                "url": items_url,
                "request_method": "POST",
                "parameter_location": "json",
                "json_body": '{"filter":{"name":"test"}}',
                "field": "filter.name",
                "checks": ["nosql_operator"],
                "authorization": f"Bearer {token}",
            },
            scope,
        )
        assert res_nosql["findings"][0]["rule"] == "api.nosql-operator"
        assert res_nosql["findings"][0]["owasp_api"] == "API8:2023"
        assert res_nosql["findings"][0]["cwe"] == "CWE-943"
        bvp_nosql = res_nosql["results"][0]["diagnostics"]["baseline_vs_probe"]
        assert bvp_nosql["baseline_status"] == 200 and bvp_nosql["probe_status"] == 200

        res_put = run_api_assessment(
            {
                "url": items_url,
                "request_method": "PUT",
                "checks": ["mass_assignment"],
                "json_body": '{"name":"seed","role":"user"}',
                "extra_fields": {"role": "admin"},
                "cleanup": True,
                "authorization": f"Bearer {token}",
            },
            scope,
        )
        assert res_put["requests"] == 3  # PUT + GET readback + PUT cleanup
        assert res_put["findings"][0]["rule"] == "api.mass-assignment"
        assert res_put["findings"][0]["owasp_api"] == "API3:2023"
        assert res_put["findings"][0]["cwe"] == "CWE-915"
        assert store == {"name": "seed", "role": "user"}

        res_gql = run_api_assessment(
            {"url": f"{base}/graphql", "checks": ["graphql_schema"]},
            scope,
        )
        assert {f["rule"] for f in res_gql["findings"]} == {
            "api.graphql-introspection",
            "api.graphql-suggestions",
            "api.graphql-batching",
        }

        for secret in (token, "live-secret-pw", "admin"):
            assert secret not in json.dumps(res_get_post)
            assert secret not in json.dumps(res_nosql)
            assert secret not in json.dumps(res_put)


def test_p0_ssrf_probe_json_and_form_work_without_mutation_grant(fake_http):
    # JSON and form POST ssrf_probe succeed without ## Разрешённые изменения
    res_json = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "parameter_location": "json",
            "field": "webhook",
            "json_body": '{"webhook":"https://example.com"}',
            "checks": ["ssrf_probe"],
        },
        SCOPE,
    )
    assert res_json["requests"] >= 1
    assert all(req.get_method() == "POST" for req in fake_http)

    fake_http.clear()
    res_post_auto = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "json_body": '{"webhook":"https://example.com"}',
            "checks": ["ssrf_probe"],
        },
        "",
    )
    assert res_post_auto["requests"] >= 1

    fake_http.clear()
    res_form = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "parameter_location": "form",
            "parameter": "callback",
            "body": "callback=https://example.com",
            "checks": ["ssrf_probe"],
        },
        SCOPE,
    )
    assert res_form["requests"] >= 1

    # Optional ## Разрешённые цели allowlist still rejects out-of-scope mutating ssrf_probe
    fake_http.clear()
    with pytest.raises(AssessmentInputError, match="Разрешённые цели"):
        run_api_assessment(
            {
                "url": "https://other.example.org/api/items",
                "request_method": "POST",
                "parameter_location": "json",
                "field": "webhook",
                "json_body": '{"webhook":"https://example.com"}',
                "checks": ["ssrf_probe"],
            },
            SCOPE,
        )
    assert fake_http == []

    fake_http.clear()
    res_query = run_api_assessment(
        {
            "url": f"{URL}?url=https://example.com/cb",
            "parameter_location": "query",
            "json_body": '{"webhook":"https://example.com"}',
            "checks": ["ssrf_probe"],
        },
        SCOPE,
    )
    assert res_query["requests"] == 1
    assert all(req.get_method() == "GET" for req in fake_http)


def test_p0_mass_assignment_marker_path_and_cleanup_fixes(monkeypatch):
    calls = []
    mode = {"case": "existing_scalar"}

    class Client:
        def open(self, request, timeout):
            assert timeout == 5.0
            calls.append(request)
            method = request.get_method()
            full_url = request.full_url
            payload = json.loads(request.data) if request.data else {}

            if mode["case"] == "existing_scalar":
                if method == "POST":
                    return Response(status=200, body=b'{"id":1,"name":"orig"}')
                return Response(status=200, body=b'{"items":[]}')

            if mode["case"] == "put_readback_restore":
                if method == "PUT" and full_url == URL:
                    return Response(status=200, body=json.dumps(payload).encode())
                if method == "GET" and full_url == READBACK:
                    return Response(status=200, body=b'{"id":1,"name":"orig","qwen_audit_marker":"persisted"}')
                raise AssertionError(f"Unexpected call {method} {full_url}")

            if mode["case"] == "post_no_location":
                if method == "POST":
                    return Response(status=201, body=b'{"id":9,"name":"orig"}')
                if method == "GET" and full_url == READBACK:
                    return Response(status=200, body=b'{"id":9,"name":"orig"}')
                raise AssertionError(f"Unexpected call {method} {full_url}")

            if mode["case"] == "post_created_location":
                if method == "POST" and full_url == URL:
                    resp = Response(status=201, body=json.dumps({"id": 99, **payload}).encode())
                    resp.headers["Location"] = f"{URL}/created-99"
                    return resp
                if method == "GET" and full_url == f"{URL}/created-99":
                    return Response(status=200, body=b'{"id":99,"qwen_audit_marker":"persisted"}')
                if method == "DELETE" and full_url == f"{URL}/created-99":
                    return Response(status=204, body=b"")
                raise AssertionError(f"Unexpected call {method} {full_url}")

            if mode["case"] == "budget_reserve":
                if method == "GET":
                    return Response(status=200, body=b'{"ok":true}')
                if method == "PUT" and full_url == URL:
                    return Response(status=200, body=json.dumps(payload).encode())
                raise AssertionError(f"Unexpected call {method} {full_url}")

            raise AssertionError(f"Unknown mode {mode['case']}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    # 1. Existing scalar field="name" without nosql_operator injects qwen_audit_marker instead of flagging "name"
    res1 = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "field": "name",
            "json_body": '{"name":"orig"}',
            "checks": ["mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    sent1 = json.loads(calls[0].data)
    assert sent1["name"] == "orig"
    assert "qwen_audit_marker" in sent1
    assert res1["results"][0]["status"] == "clear"
    assert res1["findings"] == []

    # 2. readback_url != url: PUT restores original URL (never readback_url) even if readback_url not in mutating scope
    calls.clear()
    mode["case"] = "put_readback_restore"
    res2 = run_api_assessment(
        {
            "url": URL,
            "readback_url": READBACK,
            "request_method": "PUT",
            "json_body": '{"name":"orig"}',
            "cleanup": True,
            "checks": ["mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    assert [(c.get_method(), c.full_url) for c in calls] == [
        ("PUT", URL),
        ("GET", READBACK),
        ("PUT", URL),
    ]
    assert json.loads(calls[2].data) == {"name": "orig"}
    assert res2["findings"][0]["rule"] == "api.mass-assignment"
    assert "cleanup PUT HTTP 200" in res2["results"][0]["detail"]

    # 3. POST + readback_url without Location never sends DELETE to readback_url
    calls.clear()
    mode["case"] = "post_no_location"
    res3 = run_api_assessment(
        {
            "url": URL,
            "readback_url": READBACK,
            "request_method": "POST",
            "json_body": '{"name":"orig"}',
            "cleanup": True,
            "checks": ["mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    assert [(c.get_method(), c.full_url) for c in calls] == [
        ("POST", URL),
        ("GET", READBACK),
    ]
    assert res3["results"][0]["status"] == "clear"

    # 4. POST 201 + child Location cleans up created resource when base URL is in mutating scope
    calls.clear()
    mode["case"] = "post_created_location"
    res4 = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "json_body": '{"name":"orig"}',
            "cleanup": True,
            "checks": ["mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    assert [(c.get_method(), c.full_url) for c in calls] == [
        ("POST", URL),
        ("GET", f"{URL}/created-99"),
        ("DELETE", f"{URL}/created-99"),
    ]
    assert res4["findings"][0]["rule"] == "api.mass-assignment"
    assert "cleanup DELETE HTTP 204" in res4["results"][0]["detail"]

    # 5. Cleanup budget reservation: skips GET readback at MAX_API_REQUESTS-1 so PUT restore still executes;
    # rejects mutation altogether if count >= MAX_API_REQUESTS - 1 beforehand
    monkeypatch.setattr(api_assessment, "MAX_API_REQUESTS", 3)
    calls.clear()
    mode["case"] = "budget_reserve"
    res5 = run_api_assessment(
        {
            "url": URL,
            "readback_url": READBACK,
            "request_method": "PUT",
            "json_body": '{"name":"orig"}',
            "cleanup": True,
            "checks": ["json_exposure", "mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    assert [(c.get_method(), c.full_url) for c in calls] == [
        ("PUT", URL),
        ("PUT", URL),
        ("PUT", URL),
    ]
    assert "qwen_audit_marker" in json.loads(calls[1].data)
    assert json.loads(calls[2].data) == {"name": "orig"}
    ma_res5 = [r for r in res5["results"] if r["scenario"] == "mass_assignment"][0]
    assert ma_res5["status"] == "finding"
    assert "резерв cleanup" in ma_res5["detail"]
    assert "cleanup PUT HTTP 200" in ma_res5["detail"]

    monkeypatch.setattr(api_assessment, "MAX_API_REQUESTS", 2)
    calls.clear()
    res6 = run_api_assessment(
        {
            "url": URL,
            "request_method": "PUT",
            "json_body": '{"name":"orig"}',
            "cleanup": True,
            "checks": ["json_exposure", "mass_assignment"],
        },
        MUTATION_SCOPE,
    )
    assert [(c.get_method(), c.full_url) for c in calls] == [("PUT", URL)]
    ma_res6 = [r for r in res6["results"] if r["scenario"] == "mass_assignment"][0]
    assert ma_res6["status"] == "inconclusive"
    assert "cleanup" in ma_res6["detail"]


def test_p0_openapi_yaml_int_statuses_2xx_union_large_schema_and_direct_fetch(monkeypatch):
    from qwen_ui_server.openapi_assessment import compare_response_against_schema, parse_openapi_spec

    many_props_yaml = "\n".join(f"{' ' * 18}f{i:03d}:\n{' ' * 20}type: string" for i in range(95))
    yaml_spec = f"""openapi: 3.0.3
info:
  title: Sample API
  version: 2.0.0
servers:
  - url: https://staging.example.org
paths:
  /api/items:
    get:
      responses:
        200:
          description: Ok
          content:
            application/json:
              schema:
                type: object
                properties:
{many_props_yaml}
        201:
          description: Created
          content:
            application/json:
              schema:
                type: object
                properties:
                  created_id:
                    type: integer
        default:
          description: Error
          content:
            application/json:
              schema:
                type: object
                properties:
                  error_code:
                    type: string
"""
    parsed = parse_openapi_spec(yaml_spec)
    op = parsed["endpoints"][0]
    assert op["path"] == "/api/items"
    assert len(op["response_fields"]) == 96
    assert "f094" in op["response_fields"]
    assert "created_id" in op["response_fields"]
    assert "error_code" not in op["response_fields"]
    assert "200" in op["response_fields_by_status"]
    assert "201" in op["response_fields_by_status"]
    assert op["response_fields_by_status"]["default"] == ["error_code"]

    diff_200 = compare_response_against_schema(op, {"f094": "ok"}, status_code=200)
    assert diff_200 == {"documented": True, "undocumented_fields": []}
    diff_200_err = compare_response_against_schema(op, {"error_code": "E1"}, status_code=200)
    assert diff_200_err["undocumented_fields"] == ["error_code"]
    diff_201 = compare_response_against_schema(op, {"created_id": 7}, status_code=201)
    assert diff_201 == {"documented": True, "undocumented_fields": []}

    huge_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Huge", "version": "1.0"},
        "paths": {
            "/api/huge": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "Huge",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {f"k{i:04d}": {"type": "string"} for i in range(2050)},
                                    }
                                }
                            },
                        }
                    }
                }
            }
        },
    }
    huge_op = parse_openapi_spec(json.dumps(huge_spec))["endpoints"][0]
    assert huge_op["response_fields_truncated"] is True
    assert compare_response_against_schema(huge_op, {"extra": "v"}, status_code=200) == {
        "documented": False,
        "undocumented_fields": [],
        "truncated": True,
    }

    # Direct spec URL (>128 KiB <= 512 KiB) succeeds and does not emit false api.openapi-drift
    large_desc = "d" * (200 * 1024)
    direct_spec_bytes = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Direct", "version": "1.0", "description": large_desc},
            "servers": [{"url": "https://staging.example.org"}],
            "paths": {
                "/api/items": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "OK",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"f094": {"type": "string"}},
                                        }
                                    }
                                },
                            }
                        }
                    }
                }
            },
        }
    ).encode("utf-8")
    assert 128 * 1024 < len(direct_spec_bytes) < 512 * 1024

    spec_url = "https://staging.example.org/openapi.json"
    yaml_url = "https://staging.example.org/openapi.yaml"

    requested_urls: list[str] = []

    class Client:
        def open(self, request, timeout):
            assert timeout == 5.0
            requested_urls.append(request.full_url)
            if request.full_url == spec_url:
                return Response(status=200, body=direct_spec_bytes)
            if request.full_url == yaml_url:
                return Response(status=200, body=yaml_spec.encode("utf-8"), content_type="application/yaml")
            if request.full_url == URL:
                return Response(status=200, body=b'{"f094":"ok"}')
            raise AssertionError(f"Unexpected URL {request.full_url}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    scope_all = SCOPE + f"- {spec_url}\n- {yaml_url}\n"
    res_direct = run_api_assessment(
        {"url": spec_url, "checks": ["openapi_inventory"]},
        scope_all,
    )
    assert requested_urls == [spec_url]
    assert res_direct["results"][0]["status"] == "finding"
    assert [f["rule"] for f in res_direct["findings"]] == ["api.openapi-exposed"]

    requested_urls.clear()
    res_yaml = run_api_assessment(
        {"url": URL, "openapi_url": yaml_url, "checks": ["openapi_inventory"]},
        scope_all,
    )
    assert requested_urls == [yaml_url, URL]
    assert res_yaml["results"][0]["status"] == "finding"
    assert [f["rule"] for f in res_yaml["findings"]] == ["api.openapi-exposed"]


def test_p1_rate_limit_post_method_immediate_429_and_small_page_cap(monkeypatch):
    calls = []
    mode = {"kind": "post_missing"}

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if mode["kind"] == "post_missing":
                return Response(status=200, body=b'{"ok":true}')
            if mode["kind"] == "immediate_429":
                return Response(status=429, body=b'{"error":"slow down"}')
            if mode["kind"] == "capped_25":
                from urllib.parse import parse_qs, urlsplit
                lim = parse_qs(urlsplit(request.full_url).query).get("limit", ["5"])[0]
                n = 25 if lim == "10000" else 5
                resp = Response(status=200, body=json.dumps({"items": [{"id": i} for i in range(n)]}).encode())
                resp.headers["X-RateLimit-Limit"] = "100"
                return resp
            return Response(status=200, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    res_post = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "json_body": '{"query":"x"}',
            "checks": ["rate_limit"],
        },
        MUTATION_SCOPE,
    )
    assert len(calls) == 4
    assert all(c.get_method() == "POST" for c in calls)
    assert res_post["method"] == "POST"
    assert res_post["findings"][0]["method"] == "POST"

    calls.clear()
    mode["kind"] = "immediate_429"
    res_429 = run_api_assessment({"url": URL, "checks": ["rate_limit"]}, SCOPE)
    assert res_429["requests"] == 1
    assert res_429["results"][0]["status"] == "clear"
    assert res_429["findings"] == []

    calls.clear()
    mode["kind"] = "capped_25"
    res_cap = run_api_assessment({"url": f"{URL}?limit=5", "checks": ["rate_limit"]}, SCOPE)
    assert res_cap["results"][0]["status"] == "clear"
    assert res_cap["findings"] == []


def test_p1_ssrf_query_with_json_body_post_canary_and_no_generic_validation_fp(monkeypatch):
    calls = []
    mode = {"kind": "generic_422"}

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            from urllib.parse import parse_qs, urlsplit
            q_val = parse_qs(urlsplit(request.full_url).query).get("cb", [""])[0]
            if mode["kind"] == "generic_422":
                if q_val.startswith("ftp://"):
                    return Response(status=422, body=b'{"detail":[{"msg":"invalid field format"}]}')
                return Response(status=200, body=b'{"ok":true}')
            if q_val.startswith("ftp://"):
                return Response(status=400, body=b'{"error":"unsupported scheme"}')
            return Response(status=200, body=b'{"fetched":true}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    res_no_fp = run_api_assessment(
        {
            "url": f"{URL}?cb=https://staging.example.org/cb",
            "request_method": "POST",
            "parameter_location": "query",
            "parameter": "cb",
            "json_body": '{"note":"keep"}',
            "checks": ["ssrf_probe"],
        },
        MUTATION_SCOPE,
    )
    assert len(calls) == 2
    assert all(c.get_method() == "POST" for c in calls)
    assert res_no_fp["results"][0]["status"] == "clear"
    assert res_no_fp["findings"] == []

    calls.clear()
    mode["kind"] = "scheme_diff"
    res_post_q = run_api_assessment(
        {
            "url": URL,
            "request_method": "POST",
            "parameter_location": "query",
            "parameter": "cb",
            "checks": ["ssrf_probe"],
        },
        MUTATION_SCOPE,
    )
    assert all(c.get_method() == "POST" for c in calls)
    assert res_post_q["findings"][0]["rule"] == "api.ssrf-surface"
    assert res_post_q["findings"][0]["method"] == "POST"


def test_p1_graphql_alias_threshold_jwt_none_detail_and_executed_method(monkeypatch):
    mode = {"kind": "gql_3_only"}

    class Client:
        def open(self, request, timeout):
            if mode["kind"] == "gql_3_only":
                payload = json.loads(request.data)
                if isinstance(payload, list):
                    return Response(status=400, body=b'{"errors":[{"message":"batch disabled"}]}')
                q = payload.get("query", "")
                if "__schema" in q:
                    return Response(status=400, body=b'{"errors":[{"message":"off"}]}')
                if "__type(" in q:
                    return Response(status=400, body=b'{"errors":[{"message":"off"}]}')
                if "user_" in q:
                    return Response(status=400, body=b'{"errors":[{"message":"no suggestions"}]}')
                if "a1:" in q:
                    return Response(status=200, body=b'{"data":{"a1":"Query","a2":"Query","a3":"Query"}}')
                return Response(status=400, body=b"{}")
            if mode["kind"] == "jwt_429":
                if request.headers.get("Authorization"):
                    return Response(status=200, body=b'{"user":"alice"}')
                return Response(status=429, body=b'{"error":"rate limited"}')
            payload = json.loads(request.data)
            return Response(status=200, body=json.dumps({"data": payload}).encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)

    res_gql3 = run_api_assessment({"url": URL, "checks": ["graphql_schema"]}, MUTATION_SCOPE)
    assert res_gql3["findings"] == []
    assert res_gql3["results"][0]["status"] == "clear"

    mode["kind"] = "jwt_429"
    res_jwt = run_api_assessment(
        {"url": URL, "checks": ["jwt_none"], "authorization": f"Bearer {jwt_token()}"},
        SCOPE,
    )
    assert res_jwt["results"][0]["status"] == "inconclusive"
    assert "нет базового 2xx" not in res_jwt["results"][0]["detail"]
    assert "не завершена" in res_jwt["results"][0]["detail"]

    mode["kind"] = "ma_post_default"
    res_ma = run_api_assessment(
        {"url": URL, "checks": ["mass_assignment"], "json_body": '{"name":"seed"}'},
        MUTATION_SCOPE,
    )
    assert res_ma["method"] == "POST"
    assert res_ma["findings"][0]["method"] == "POST"


def test_p1_openapi_yaml_block_markdown_merge_refs_security_servers_and_partial_paths(monkeypatch):
    from qwen_ui_server import openapi_assessment
    from qwen_ui_server.assessment_runner import AssessmentCancelled

    monkeypatch.setattr(openapi_assessment, "_pyyaml", None)

    markdown_bullets = "\n".join(f"        * bullet item {i} and *bold{i}*" for i in range(45))
    yaml_spec = f"""openapi: 3.1.0
info:
  title: Merged API
  version: 3.1.0
servers:
  - url: https://api.example.org/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
  x-common-op: &common_op
    summary: Shared merged endpoint summary
    responses:
      200:
        description: ok
  schemas:
    BaseItem:
      type: object
      properties:
        id:
          type: integer
    "My Schema":
      $ref: "#/components/schemas/BaseItem"
      properties:
        extra:
          type: string
    StringPrim:
      allOf:
        - type: string
          example: hello_allof
paths:
  /public-items:
    security:
      - {{}}
    get:
      description: |
        # Heading inside block scalar
        ---
        ### Another section
{markdown_bullets}
      parameters:
        -   name: active
            in: query
            schema:
              type: boolean
              example: true
        -   name: label
            in: query
            schema:
              $ref: "#/components/schemas/StringPrim"
      responses:
        200:
          description: ok
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/My%20Schema"
  /doc-{{id}}.pdf:
    servers:
      - url: https://files.example.org/cdn/v2
    post:
      <<: *common_op
      security:
        - {{}}
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                file_name:
                  type: string
                  example: "hello world & more"
"""
    parsed = openapi_assessment.parse_openapi_spec(yaml_spec)
    assert len(parsed["endpoints"]) == 2
    assert parsed["spec_summary"]["security_schemes"] == [
        {"name": "bearerAuth", "type": "http", "scheme": "bearer"},
        {"name": "apiKeyAuth", "type": "apiKey", "in": "header", "param_name": "X-API-Key"},
    ]

    ep_pub = next(ep for ep in parsed["endpoints"] if ep["path"] == "/public-items")
    assert ep_pub["sample_query"] == {"active": "true", "label": "hello_allof"}
    assert ep_pub["response_fields"] == ["extra", "id"]

    ep_doc = next(ep for ep in parsed["endpoints"] if ep["path"] == "/doc-{id}.pdf")
    assert ep_doc["summary"] == "Shared merged endpoint summary"
    assert ep_doc["url"] == "https://files.example.org/cdn/v2/doc-{id}.pdf"
    assert ep_doc["requires_auth"] is False
    assert ep_doc["sample_body"] == "file_name=hello+world+%26+more"

    # match_openapi_operation handles per-op base-path stripping & partial-segment template
    m_doc = openapi_assessment.match_openapi_operation(
        parsed, "https://files.example.org/cdn/v2/doc-42.pdf", "POST"
    )
    assert m_doc["matched"] is True
    assert m_doc["operation"]["path"] == "/doc-{id}.pdf"

    # cancel_event aborts fetch_and_parse_openapi_spec before network
    cancel_ev = threading.Event()
    cancel_ev.set()
    with pytest.raises(AssessmentCancelled):
        openapi_assessment.fetch_and_parse_openapi_spec(
            "https://staging.example.org/openapi.yaml",
            SCOPE + "- https://staging.example.org/openapi.yaml\n",
            cancel_event=cancel_ev,
        )


def test_p1_yaml_seq_merge_preserves_explicit_keys_in_all_orders(monkeypatch):
    from qwen_ui_server import openapi_assessment

    monkeypatch.setattr(openapi_assessment, "_pyyaml", None)
    spec_text = """openapi: 3.0.3
info:
  title: Merge Seq Order
  version: 1.0.0
components:
  x-base-param: &base_param
    name: default_name
    in: query
    required: false
paths:
  /search:
    get:
      parameters:
        - name: custom_before
          <<: *base_param
        - <<: *base_param
          name: custom_after
        - name: custom_middle
          <<: *base_param
          required: true
        - <<: *base_param
      responses:
        200:
          description: ok
"""
    parsed = openapi_assessment.parse_openapi_spec(spec_text)
    params = parsed["endpoints"][0]["parameters"]
    assert [(p["name"], p["in"], p["required"]) for p in params] == [
        ("custom_before", "query", False),
        ("custom_after", "query", False),
        ("custom_middle", "query", True),
        ("default_name", "query", False),
    ]


def test_p2_diagnostics_attribution_for_mass_assignment_readback_and_openapi_candidate(monkeypatch):
    class AttrClient:
        def open(self, request, timeout):
            if request.get_method() == "PATCH" and request.full_url.endswith("/api/users/1"):
                payload = json.loads(request.data)
                self._marker = payload.get("qwen_audit_marker")
                return Response(status=204, body=b"")
            if request.get_method() == "GET" and request.full_url.endswith("/api/users/1/profile"):
                return Response(
                    status=200,
                    body=json.dumps({"profile": {"qwen_audit_marker": self._marker}}).encode(),
                )
            if request.get_method() == "GET" and request.full_url.endswith("/openapi.json"):
                return Response(status=404, body=b'{"error":"not found"}')
            return Response(status=404, body=b"{}")

    @contextmanager
    def opener():
        yield AttrClient()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    scope = (
        "## Разрешённые цели\n- https://staging.example.org/\n"
        "## Разрешённые изменения\n- https://staging.example.org/api/users/1\n"
    )
    res_ma = run_api_assessment(
        {
            "url": "https://staging.example.org/api/users/1",
            "readback_url": "https://staging.example.org/api/users/1/profile",
            "request_method": "PATCH",
            "checks": ["mass_assignment"],
            "json_body": '{"name":"alice"}',
        },
        scope,
    )
    assert res_ma["method"] == "PATCH"
    ma_diag = res_ma["results"][0]["diagnostics"]
    assert ma_diag["path"] == "/api/users/1/profile"
    assert ma_diag["method"] == "GET"
    assert ma_diag["status"] == 200

    res_oa = run_api_assessment(
        {
            "url": "https://staging.example.org/api/users/1",
            "request_method": "POST",
            "checks": ["openapi_inventory"],
            "openapi_url": "https://staging.example.org/openapi.json",
        },
        scope,
    )
    oa_diag = res_oa["results"][0]["diagnostics"]
    assert oa_diag["path"] == "/openapi.json"
    assert oa_diag["method"] == "GET"
    assert oa_diag["status"] == 404


def test_p2_api_assessment_parses_scope_policy_once_and_has_no_circular_catalog(monkeypatch):
    from qwen_ui_server import api_probes, assessment_runner, scope_policy

    calls = []
    real_parse = scope_policy.parse_scope_policy

    def counted_parse(scope_text):
        calls.append(scope_text)
        return real_parse(scope_text)

    monkeypatch.setattr(scope_policy, "parse_scope_policy", counted_parse)
    monkeypatch.setattr(api_assessment, "parse_scope_policy", counted_parse)

    class SimpleClient:
        def open(self, request, timeout):
            return Response(status=200, body=b'{"ok":true}')

    @contextmanager
    def opener():
        yield SimpleClient()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    res = run_api_assessment(
        {
            "url": URL,
            "readback_url": READBACK,
            "checks": ["json_exposure", "mass_assignment", "openapi_inventory"],
            "json_body": '{"name":"alice"}',
            "cleanup": True,
            "request_method": "PATCH",
        },
        MUTATION_SCOPE + f"- {READBACK}\n",
    )
    assert res["requests"] >= 4
    assert len(calls) == 1
    assert set(api_probes.API_CHECK_HANDLERS.keys()) == set(api_assessment.API_CHECKS)
    assert api_assessment.get_assessment_catalog() == assessment_runner.get_assessment_catalog()


def test_p2_run_api_assessment_live_trickle_stall_and_mid_request_cancel():
    from http.server import BaseHTTPRequestHandler

    release_stall = threading.Event()
    mode = {"cancel_mid": False, "hits": 0}
    cancel_ev = threading.Event()

    class TrickleApiHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            mode["hits"] += 1
            if mode["cancel_mid"]:
                cancel_ev.set()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "4096")
            self.end_headers()
            self.wfile.write(b'{"partial":')
            self.wfile.flush()
            release_stall.wait(timeout=1.5)

        def log_message(self, *_args):
            return

    with local_http_server(TrickleApiHandler) as (_server, base, _port):
        try:
            api_url = f"{base}/api/slow"
            scope = f"## Разрешённые цели\n- {api_url}\n"

            # 1. Live trickle stall bounded by dynamic per-read socket timeout
            t0 = real_time.monotonic()
            res_stall = run_api_assessment(
                {"url": api_url, "checks": ["json_exposure"]},
                scope,
                request_deadline_seconds=0.14,
                deadline_seconds=0.35,
            )
            elapsed = real_time.monotonic() - t0
            assert elapsed < 0.65
            assert res_stall["requests"] == 1
            assert res_stall["results"][0]["status"] == "error"
            assert res_stall["results"][0]["diagnostics"]["status"] is None

            # 2. Mid-request cancellation stops during chunked/stalled read and skips 2nd check
            release_stall.clear()
            mode["cancel_mid"] = True
            mode["hits"] = 0
            cancel_ev.clear()
            t1 = real_time.monotonic()
            res_cancel = run_api_assessment(
                {"url": api_url, "checks": ["json_exposure", "rate_limit"]},
                scope,
                cancel_event=cancel_ev,
                request_deadline_seconds=0.2,
                deadline_seconds=2.0,
            )
            cancel_elapsed = real_time.monotonic() - t1
            assert cancel_elapsed < 0.75
            assert mode["hits"] == 1
            assert res_cancel["requests"] == 1
            assert [r["status"] for r in res_cancel["results"]] == ["error", "error"]
            assert "отмен" in res_cancel["results"][0]["detail"].lower()
            assert "отмен" in res_cancel["results"][1]["detail"].lower()
        finally:
            release_stall.set()






