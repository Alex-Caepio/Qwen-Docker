"""Scoped active HTTP assessment with deterministic in-memory transport."""

from __future__ import annotations

from contextlib import contextmanager
from email.message import Message
import io
import json
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from urllib.request import ProxyHandler

import pytest

from qwen_ui_server import AppController
from qwen_ui_server import assessment_runner
from qwen_ui_server.assessment_runner import AssessmentInputError, run_assessment
from qwen_ui_server.http_server import QwenUIHandler


class FakeResponse:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self.body = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.body.close()

    def read(self, size):
        return self.body.read(size)

    def getcode(self):
        return self.status


@pytest.fixture
def fake_http(monkeypatch):
    calls = []

    class FakeOpener:
        def open(self, request, timeout):
            assert timeout == 5.0
            calls.append(request)
            parsed = urlsplit(request.full_url)
            value = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
            if parsed.path == "/search" and request.get_method() == "TRACE":
                marker = next((value for key, value in request.header_items() if key.lower() == "x-qwen-audit"), "")
                return FakeResponse(200, {"Content-Type": "message/http"}, f"TRACE /search HTTP/1.1\r\nX-Qwen-Audit: {marker}\r\n".encode())
            if parsed.path == "/search" and "\r\nX-Qwen-Audit-" in value:
                match = re.search(r"\r\n(X-Qwen-Audit-[0-9a-f]+): (audit-[0-9a-f]+)", value)
                if match:
                    return FakeResponse(200, {match.group(1): match.group(2)})
            if parsed.path == "/search" and "{{7*13}}" in value:
                rendered = value.replace("{{7*13}}", "91")
                return FakeResponse(200, {"Content-Type": "text/html"}, f"<html>{rendered}</html>".encode())
            if request.get_method() == "OPTIONS":
                return FakeResponse(204, {
                    "Access-Control-Allow-Origin": request.headers.get("Origin", ""),
                    "Access-Control-Allow-Credentials": "true",
                })
            if parsed.path == "/large":
                return FakeResponse(200, {"Content-Type": "text/html"}, b"x" * (129 * 1024))
            if value.startswith("https://audit-"):
                return FakeResponse(302, {"Location": value})
            if value.endswith("'"):
                return FakeResponse(500, body=b"SQL syntax error")
            return FakeResponse(200, {"Content-Type": "text/html"}, f"<html>{value}</html>".encode())

    @contextmanager
    def opener():
        yield FakeOpener()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    return calls


def test_five_scenarios_find_evidence_with_five_requests_and_no_redirect_follow(fake_http):
    result = run_assessment(
        {"url": "https://staging.example.org/search?q=ok", "parameter": "q", "scenarios": ["headers", "cors", "reflection", "redirect", "sql_error"]},
        "## Разрешённые цели\n- https://staging.example.org/search\n",
    )
    assert result["requests"] == len(fake_http) == 5
    assert {item["rule"] for item in result["findings"]} >= {
        "active.csp", "active.cors", "active.reflection", "active.redirect", "active.sql-error"
    }
    assert len(result["results"]) == 5
    assert all(urlsplit(request.full_url).path == "/search" for request in fake_http)
    assert all(urlsplit(request.full_url).hostname == "staging.example.org" for request in fake_http)
    assert all("SQL syntax" not in item["evidence"] for item in result["findings"])


def test_three_new_scenarios_detect_only_their_canaries(fake_http):
    url = "https://staging.example.org/search?q=ok"
    scope = "## Разрешённые цели\n- https://staging.example.org/search\n"
    result = run_assessment(
        {"url": url, "parameter": "q", "scenarios": ["header_injection", "template", "trace"]},
        scope,
    )
    assert result["requests"] == len(fake_http) == 4
    assert {item["rule"] for item in result["findings"]} == {
        "active.header-injection", "active.template", "active.trace"
    }
    assert all(item["status"] == "finding" for item in result["results"])
    assert all(urlsplit(request.full_url).hostname == "staging.example.org" for request in fake_http)


def test_new_scenarios_ignore_plain_reflection(fake_http):
    url = "https://staging.example.org/safe?q=ok"
    scope = "## Разрешённые цели\n- https://staging.example.org/safe\n"
    result = run_assessment(
        {"url": url, "parameter": "q", "scenarios": ["header_injection", "template", "trace"]},
        scope,
    )
    assert result["requests"] == 4
    assert result["findings"] == []
    assert all(item["status"] == "clear" for item in result["results"])


def test_all_scenarios_stay_within_eight_request_budget(fake_http):
    url = "https://staging.example.org/search?q=ok"
    result = run_assessment(
        {"url": url, "parameter": "q", "scenarios": list(assessment_runner.SCENARIOS)},
        "## Разрешённые цели\n- https://staging.example.org/search\n",
    )
    assert result["requests"] == len(fake_http) == 8
    assert len(result["results"]) == len(assessment_runner.SCENARIOS) == 8
    assert all(urlsplit(request.full_url).hostname == "staging.example.org" for request in fake_http)


def test_explicit_credentials_go_only_to_scoped_get_requests(fake_http):
    url = "https://staging.example.org/search?q=ok"
    result = run_assessment(
        {
            "url": url,
            "scenarios": ["headers", "cors", "trace"],
            "authorization": "Bearer test-secret",
            "cookie": "session=test-cookie",
        },
        "## Разрешённые цели\n- https://staging.example.org/search\n",
    )
    assert result["requests"] == len(fake_http) == 3
    for request in fake_http:
        names = {name.lower(): value for name, value in request.header_items()}
        if request.get_method() == "GET":
            assert names["authorization"] == "Bearer test-secret"
            assert names["cookie"] == "session=test-cookie"
        else:
            assert "authorization" not in names
            assert "cookie" not in names
    assert "test-secret" not in json.dumps(result)
    assert "test-cookie" not in json.dumps(result)


def test_credentials_reject_plain_http_and_control_characters(fake_http):
    scope = "## Разрешённые цели\n- http://staging.example.org/search\n"
    with pytest.raises(AssessmentInputError):
        run_assessment(
            {"url": "http://staging.example.org/search", "scenarios": ["headers"], "authorization": "Bearer secret"},
            scope,
        )
    with pytest.raises(AssessmentInputError):
        run_assessment(
            {"url": "http://staging.example.org/search", "scenarios": ["headers"], "cookie": "a=1\r\nHost: other.example"},
            scope,
        )
    assert fake_http == []


def test_scope_and_input_fail_closed_without_network(fake_http):
    scope = "## Разрешённые цели\n- https://staging.example.org/app\n## Ограничения\n- https://staging.example.org/search\n"
    cases = [
        {"url": "https://staging.example.org/search", "scenarios": ["headers"]},
        {"url": "https://staging.example.org/application", "scenarios": ["headers"]},
        {"url": "https://staging.example.org/app/../search", "scenarios": ["headers"]},
        {"url": "https://staging.example.org/app/%2e%2e/search", "scenarios": ["headers"]},
        {"url": "https://staging.example.org/app/%252e%252e/search", "scenarios": ["headers"]},
        {"url": "https://other.example.org/app", "scenarios": ["headers"]},
        {"url": "https://staging.example.org:8443/app", "scenarios": ["headers"]},
        {"url": "https://staging.example.org/app", "scenarios": ["reflection"], "parameter": "bad name"},
        {"url": "https://staging.example.org/app", "scenarios": ["headers", "headers"]},
        {"url": "https://staging.example.org/app", "scenarios": ["unknown"]},
        {"url": "https://user:pass@staging.example.org/app", "scenarios": ["headers"]},
    ]
    for case in cases:
        with pytest.raises(AssessmentInputError):
            run_assessment(case, scope)
    assert fake_http == []


def test_header_only_check_does_not_read_large_body(fake_http):
    url = "https://staging.example.org/large"
    scope = f"## Разрешённые цели\n- {url}\n"
    headers = run_assessment({"url": url, "scenarios": ["headers"]}, scope)
    assert headers["requests"] == 1
    assert headers["results"][0]["status"] == "finding"
    reflection = run_assessment(
        {"url": url, "scenarios": ["reflection"], "parameter": "q"}, scope
    )
    assert reflection["results"][0]["status"] == "error"
    assert reflection["results"][0]["detail"] == "Ответ цели превышает 128 КиБ"


def test_independent_scenarios_continue_after_large_baseline(fake_http):
    url = "https://staging.example.org/large"
    result = run_assessment(
        {"url": url, "scenarios": ["reflection", "cors"], "parameter": "q"},
        "## Разрешённые цели\n- https://staging.example.org/large\n",
    )
    assert result["requests"] == len(fake_http) == 2
    assert [item["status"] for item in result["results"]] == ["error", "finding"]
    assert {item["rule"] for item in result["findings"]} == {"active.cors"}


def test_real_opener_disables_proxies_and_redirects():
    with assessment_runner._opener() as opener:
        # build_opener suppresses its default environment ProxyHandler when an
        # empty explicit ProxyHandler is supplied, so none remains installed.
        assert not any(isinstance(handler, ProxyHandler) for handler in opener.handlers)
        redirects = [handler for handler in opener.handlers if isinstance(handler, assessment_runner._NoRedirect)]
        assert len(redirects) == 1
        assert redirects[0].redirect_request(None, None, 302, "Found", {}, "https://other.example") is None


def test_authenticated_route_uses_current_scope_and_rejects_missing_auth(tmp_path, fake_http):
    controller = AppController(base_dir=tmp_path, token="active-test-token")
    controller.port = 8765
    payload = {"url": "https://staging.example.org/search", "scenarios": ["headers"]}

    def call(headers):
        handler = object.__new__(QwenUIHandler)
        handler.server = SimpleNamespace(controller=controller)
        handler.path = "/api/assessment/run"
        raw = json.dumps(payload).encode()
        handler.rfile = io.BytesIO(raw)
        handler.headers = Message()
        for key, value in {"Content-Length": str(len(raw)), "Origin": "http://127.0.0.1:8765", **headers}.items():
            handler.headers[key] = value
        replies = []
        handler._send_json = lambda status, data: replies.append((status, data))
        handler._handle_post()
        return replies[0]

    try:
        assert call({})[0] == 403
        assert call({"X-Qwen-Token": controller.token})[0] == 400
        assert fake_http == []
        controller.scope_path.write_text("## Разрешённые цели\n- https://staging.example.org/search\n", encoding="utf-8")
        status, result = call({"X-Qwen-Token": controller.token})
        assert status == 200
        assert result["requests"] == 1
        assert len(fake_http) == 1
    finally:
        controller.shutdown()
