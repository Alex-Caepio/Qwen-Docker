"""Bounded API checks adapted from the book's test categories."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from email.message import Message
import io
import json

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
                return Response(body=b'{"account":{"password_hash":"hidden-value"},"items":[]}')
            payload = json.loads(request.data)
            if "query" in payload:
                return Response(body=b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
            return Response(body=b'{"ok":true}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(api_assessment, "_opener", opener)
    return calls


def test_json_exposure_and_graphql_schema_do_not_store_values(fake_http):
    result = run_api_assessment({"url": URL, "checks": ["json_exposure", "graphql_schema"],
                                 "authorization": "Bearer hidden-token"}, SCOPE)
    assert result["requests"] == len(fake_http) == 2
    assert {item["rule"] for item in result["findings"]} == {
        "api.sensitive-fields", "api.graphql-introspection"
    }
    assert "hidden-value" not in json.dumps(result)
    assert "hidden-token" not in json.dumps(result)
    assert all(call.full_url == URL for call in fake_http)
    assert all(call.headers["Authorization"] == "Bearer hidden-token" for call in fake_http)


def test_nosql_probe_requires_exact_mutation_grant_and_preserves_other_fields(fake_http):
    body = '{"filter":{"name":"test"},"safe":"unchanged"}'
    data = {"url": URL, "checks": ["nosql_operator"], "json_body": body, "field": "filter.name"}
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_api_assessment(data, SCOPE)
    assert fake_http == []
    result = run_api_assessment(data, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 2
    first, second = [json.loads(call.data) for call in fake_http]
    assert first["filter"]["name"] == "test"
    assert second["filter"]["name"] == {"$eq": "test"}
    assert second["safe"] == "unchanged"
    assert result["findings"][0]["rule"] == "api.nosql-operator"
    assert "unchanged" not in json.dumps(result)


def test_jwt_probe_keeps_claims_but_removes_signature_and_session_cookie(fake_http):
    token = jwt_token()
    data = {"url": URL, "checks": ["jwt_none"], "authorization": f"Bearer {token}"}
    result = run_api_assessment(data, SCOPE)
    assert result["requests"] == len(fake_http) == 2
    original = fake_http[0].headers["Authorization"].split(" ", 1)[1]
    changed = fake_http[1].headers["Authorization"].split(" ", 1)[1]
    assert original.split(".")[1] == changed.split(".")[1]
    assert changed.endswith(".")
    assert result["findings"][0]["rule"] == "api.jwt-none"
    assert token not in json.dumps(result)
    with pytest.raises(AssessmentInputError, match="Cookie"):
        run_api_assessment({**data, "cookie": "session=other"}, SCOPE)
    assert len(fake_http) == 2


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


def test_all_checks_stay_under_six_requests(fake_http):
    result = run_api_assessment({
        "url": URL, "checks": list(api_assessment.API_CHECKS),
        "json_body": '{"filter":{"name":"test"}}', "field": "filter.name",
        "readback_url": READBACK, "authorization": f"Bearer {jwt_token()}",
    }, MUTATION_SCOPE)
    assert result["requests"] == len(fake_http) == 8
    assert len(result["results"]) == len(api_assessment.API_CHECKS)


def test_controller_uses_current_scope_for_api_mode(tmp_path, fake_http):
    controller = AppController(base_dir=tmp_path, token="api-test-token")
    try:
        payload = {"mode": "api", "url": URL, "checks": ["json_exposure"]}
        status, _ = controller.run_http_assessment(payload)
        assert status == 400
        assert fake_http == []
        controller.scope_path.write_text(SCOPE, encoding="utf-8")
        status, result = controller.run_http_assessment(payload)
        assert status == 200
        assert result["requests"] == 1
    finally:
        controller.shutdown()
