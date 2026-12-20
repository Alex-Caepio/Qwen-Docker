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

from tests.assessment_test_helpers import local_http_server
from qwen_ui_server import AppController
from qwen_ui_server import assessment_runner
from qwen_ui_server.assessment_runner import AssessmentInputError, run_access_comparison, run_assessment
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
            # Subtracting monotonic timestamps can introduce floating-point roundoff.
            assert timeout == pytest.approx(10.0, abs=1e-9)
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
        # Without SCOPE.md, public target runs cleanly
        status_default, result_default = call({"X-Qwen-Token": controller.token})
        assert status_default == 200
        assert result_default["requests"] == 1
        assert len(fake_http) == 1

        # Populated ## Разрешённые цели rejects mismatched targets before network
        controller.scope_path.write_text("## Разрешённые цели\n- https://other.example.org/\n", encoding="utf-8")
        assert call({"X-Qwen-Token": controller.token})[0] == 400
        assert len(fake_http) == 1

        controller.scope_path.write_text("## Разрешённые цели\n- https://staging.example.org/search\n", encoding="utf-8")
        status, result = call({"X-Qwen-Token": controller.token})
        assert status == 200
        assert result["requests"] == 1
        assert len(fake_http) == 2
    finally:
        controller.shutdown()


@pytest.mark.parametrize("location,body", [
    ("json", '{"q":"original","safe":"unchanged"}'),
    ("form", "q=original&safe=unchanged"),
])
def test_post_mutates_only_selected_field_and_keeps_credentials_out_of_report(monkeypatch, location, body):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            payload = request.data.decode()
            value = json.loads(payload)["q"] if location == "json" else parse_qs(payload)["q"][0]
            return FakeResponse(200, {"Content-Type": "text/html"}, f"<html>{value}</html>".encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    result = run_assessment({
        "url": "https://staging.example.org/search", "request_method": "POST",
        "parameter_location": location, "body": body, "parameter": "q",
        "scenarios": ["reflection"], "authorization": "Bearer hidden",
    }, "## Разрешённые цели\n- https://staging.example.org/search\n## Разрешённые изменения\n- https://staging.example.org/search\n")
    assert result["requests"] == len(calls) == 2
    assert all(call.get_method() == "POST" for call in calls)
    assert all(call.headers["Authorization"] == "Bearer hidden" for call in calls)
    assert all("unchanged" in call.data.decode() for call in calls)
    assert {item["rule"] for item in result["findings"]} == {"active.reflection"}
    assert "hidden" not in json.dumps(result)


def test_raw_http_copy_replays_scoped_post_without_untrusted_headers(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return FakeResponse(200, {"Content-Type": "text/html"}, request.data or b"")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    url = "https://staging.example.org/search"
    raw = "POST /search HTTP/1.1\r\nHost: staging.example.org\r\nContent-Type: application/x-www-form-urlencoded\r\nAuthorization: Bearer copied\r\nX-CSRF-Token: csrf-secret\r\nX-Untrusted: no\r\n\r\nq=old&safe=yes"
    result = run_assessment({"url": url, "raw_request": raw, "parameter": "q", "scenarios": ["reflection"]},
                            f"## Разрешённые цели\n- {url}\n## Разрешённые изменения\n- {url}\n")
    assert result["requests"] == 2
    assert all(call.headers["Authorization"] == "Bearer copied" for call in calls)
    assert all(call.headers["X-csrf-token"] == "csrf-secret" for call in calls)
    assert all("X-untrusted" not in call.headers for call in calls)
    assert all(b"safe=yes" in call.data for call in calls)
    assert "copied" not in json.dumps(result)
    assert "csrf-secret" not in json.dumps(result)


def test_invalid_post_or_copied_host_fails_before_network(fake_http):
    url = "https://staging.example.org/search"
    scope = f"## Разрешённые цели\n- {url}\n## Разрешённые изменения\n- {url}\n"
    cases = [
        {"request_method": "POST", "parameter_location": "json", "body": "{}", "parameter": "q"},
        {"request_method": "POST", "parameter_location": "form", "body": "other=1", "parameter": "q"},
        {"raw_request": "GET /search HTTP/1.1\r\nHost: other.example\r\n\r\n", "parameter": "q"},
        {"raw_request": "GET /other HTTP/1.1\r\nHost: staging.example.org\r\n\r\n", "parameter": "q"},
    ]
    for fields in cases:
        with pytest.raises(AssessmentInputError):
            run_assessment({"url": url, "scenarios": ["reflection"], **fields}, scope)
    assert not fake_http


def test_nested_json_field_is_the_only_mutated_value(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(json.loads(request.data))
            return FakeResponse(200, {"Content-Type": "text/html"}, calls[-1]["filter"]["q"].encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    run_assessment({"url": "https://staging.example.org/search", "request_method": "POST",
                    "parameter_location": "json", "body": '{"filter":{"q":"old"},"safe":"yes"}',
                    "parameter": "filter.q", "scenarios": ["reflection"]},
                   "## Разрешённые цели\n- https://staging.example.org/search\n## Разрешённые изменения\n- https://staging.example.org/search\n")
    assert calls[0]["filter"]["q"] == "old"
    assert calls[1]["filter"]["q"].startswith("<qwen-audit-")
    assert calls[1]["safe"] == "yes"


def test_access_comparison_uses_independent_credentials_and_no_secret_output(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return FakeResponse(200, body=b"private object")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    url = "https://staging.example.org/objects/7"
    result = run_access_comparison({
        "url": url, "owner": {"authorization": "Bearer owner-secret"},
        "other": {"authorization": "Bearer other-secret"},
    }, "## Разрешённые цели\n- https://staging.example.org/objects\n")
    assert result["requests"] == len(calls) == 2
    assert calls[0].headers["Authorization"] != calls[1].headers["Authorization"]
    assert result["findings"][0]["rule"] == "active.access-comparison"
    assert "secret" not in json.dumps(result)
    with pytest.raises(AssessmentInputError):
        run_access_comparison({"url": url, "owner": {"cookie": "a=1"}, "other": {"cookie": "a=1"}},
                              "## Разрешённые цели\n- https://staging.example.org/objects\n")
    assert len(calls) == 2


def test_access_comparison_does_not_flag_denied_second_account(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return FakeResponse(200 if len(calls) == 1 else 403, body=b"private object" if len(calls) == 1 else b"denied")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    result = run_access_comparison({
        "url": "https://staging.example.org/object/7",
        "owner": {"cookie": "session=owner"}, "other": {"cookie": "session=other"},
    }, "## Разрешённые цели\n- https://staging.example.org/object\n")
    assert result["findings"] == []
    assert [item["status"] for item in result["comparison"]] == [200, 403]


def test_function_access_comparison_uses_distinct_bfla_rule(fake_http):
    result = run_access_comparison({
        "url": "https://staging.example.org/search", "access_kind": "function",
        "owner": {"authorization": "Bearer privileged"},
        "other": {"authorization": "Bearer unprivileged"},
    }, "## Разрешённые цели\n- https://staging.example.org/search\n")
    assert result["requests"] == 2
    assert result["findings"][0]["rule"] == "active.function-access"
    assert "privileged" not in json.dumps(result)


def test_delay_applies_between_requests_and_is_bounded(fake_http, monkeypatch):
    delays = []
    monkeypatch.setattr(assessment_runner.time, "sleep", delays.append)
    url = "https://staging.example.org/search?q=ok"
    scope = "## Разрешённые цели\n- https://staging.example.org/search\n"
    result = run_assessment({"url": url, "parameter": "q", "scenarios": ["reflection", "template"], "delay_ms": 300}, scope)
    assert result["requests"] == 3
    assert delays == [0.3, 0.3]
    with pytest.raises(AssessmentInputError):
        run_assessment({"url": url, "scenarios": ["headers"], "delay_ms": 2001}, scope)


def test_access_comparison_preserves_post_body_and_replay_headers(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return FakeResponse(200, body=b'{"item":7}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    url = "https://staging.example.org/api/items"
    raw_owner = (
        "POST /api/items HTTP/1.1\r\n"
        "Host: staging.example.org\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer owner-secret\r\n"
        "X-CSRF-Token: owner-csrf\r\n"
        "X-Requested-With: XMLHttpRequest\r\n"
        "\r\n"
        '{"id":7}'
    )
    raw_other = (
        "POST /api/items HTTP/1.1\r\n"
        "Host: staging.example.org\r\n"
        "Content-Type: application/json\r\n"
        "Authorization: Bearer other-secret\r\n"
        "X-CSRF-Token: other-csrf\r\n"
        "\r\n"
        '{"id":7}'
    )
    result = run_access_comparison(
        {"url": url, "owner": {"raw_request": raw_owner}, "other": {"raw_request": raw_other}},
        f"## Разрешённые цели\n- {url}\n## Разрешённые изменения\n- {url}\n",
    )
    assert result["requests"] == len(calls) == 2
    assert all(call.get_method() == "POST" for call in calls)
    assert all(call.data == b'{"id":7}' for call in calls)
    assert calls[0].headers["X-csrf-token"] == "owner-csrf"
    assert calls[0].headers["X-requested-with"] == "XMLHttpRequest"
    assert calls[1].headers["X-csrf-token"] == "other-csrf"
    assert result["findings"][0]["rule"] == "active.access-comparison"
    assert "POST /api/items" in result["findings"][0]["evidence"]
    assert "owner-csrf" not in json.dumps(result)


def test_access_comparison_returns_structured_error_on_request2_failure(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if len(calls) == 1:
                return FakeResponse(200, body=b"ok")
            raise OSError("connection refused")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    result = run_access_comparison(
        {
            "url": "https://staging.example.org/objects/7",
            "owner": {"authorization": "Bearer owner-secret"},
            "other": {"authorization": "Bearer other-secret"},
        },
        "## Разрешённые цели\n- https://staging.example.org/objects\n",
    )
    assert result["requests"] == 2
    assert len(result["comparison"]) == 1
    assert result["findings"] == []
    assert result["results"][0]["scenario"] == "access"
    assert result["results"][0]["status"] == "error"
    assert len(result["results"][0]["detail"]) <= 240
    assert "Ошибка запроса 2" in result["results"][0]["detail"]


def test_assessment_deadlines_cancellation_and_mode_validation(tmp_path, monkeypatch):
    import threading
    import time as real_time

    # 1. Slow trickling response hits monotonic per-request deadline
    class TrickleResponse:
        status = 200
        headers = Message()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _size):
            real_time.sleep(0.03)
            return b"a"

        def getcode(self):
            return 200

    class SlowClient:
        def open(self, request, timeout):
            return TrickleResponse()

    @contextmanager
    def slow_opener():
        yield SlowClient()

    monkeypatch.setattr(assessment_runner, "_opener", slow_opener)
    res_timeout = run_assessment(
        {"url": "https://staging.example.org/slow", "parameter": "q", "scenarios": ["reflection", "trace"]},
        "## Разрешённые цели\n- https://staging.example.org/slow\n",
        request_deadline_seconds=0.05,
        deadline_seconds=0.08,
    )
    assert all(item["status"] == "error" for item in res_timeout["results"])
    assert all(len(item["detail"]) <= 240 for item in res_timeout["results"])

    # 2. cancel_event stops run immediately and shutdown() triggers controller cancel event
    cancel_ev = threading.Event()
    cancel_ev.set()
    res_cancel = run_assessment(
        {"url": "https://staging.example.org/slow", "scenarios": ["cors", "trace"]},
        "## Разрешённые цели\n- https://staging.example.org/slow\n",
        cancel_event=cancel_ev,
    )
    assert res_cancel["requests"] == 0
    assert [item["status"] for item in res_cancel["results"]] == ["error", "error"]

    ctrl = AppController(base_dir=tmp_path, token="tok-cancel")
    try:
        st_bad, err_bad = ctrl.run_http_assessment({"mode": "invalid"})
        assert st_bad == 400 and "режим" in err_bad["error"].lower()
        ctrl.shutdown()
        assert ctrl._assessment_cancel_event.is_set()
        st_down, _ = ctrl.run_http_assessment({"url": "https://staging.example.org/slow", "scenarios": ["headers"]})
        assert st_down == 503
    finally:
        ctrl.shutdown()


def test_wave2_path_query_origin_raw_crlf_and_host_equivalence(monkeypatch):
    # 1. Reject matrix `;` parameter traversal (plain & encoded)
    assert assessment_runner._safe_path("/admin/..;v=1/users") is False
    assert assessment_runner._safe_path("/admin/%2e%2e;x=1/users") is False
    assert assessment_runner._safe_path("/./secret") is False
    assert assessment_runner._safe_path("/v1;matrix=1/items") is True

    # 2. Trailing dot hostname normalization in _origin & Host header equivalence on :443 / :80
    scope = (
        "## Разрешённые цели\n- https://staging.example.org/api/v1?tenant=acme\n"
        "## Разрешённые изменения\n- https://staging.example.org/api/v1/users?tenant=acme\n"
    )
    captured = []

    class RecordingClient:
        def open(self, request, timeout):
            captured.append((request.full_url, request.data, dict(request.header_items())))
            return FakeResponse(200, {}, b"ok")

    @contextmanager
    def rec_opener():
        yield RecordingClient()

    monkeypatch.setattr(assessment_runner, "_opener", rec_opener)

    # Mismatched scope query param rejected cleanly
    with pytest.raises(AssessmentInputError):
        run_assessment(
            {"url": "https://staging.example.org/api/v1/users?tenant=other", "scenarios": ["headers"]},
            scope,
        )

    # Trailing dot + matching query + raw_request preserving body \n without rewriting to \r\n + default :443 Host
    res = run_assessment(
        {
            "url": "https://staging.example.org./api/v1/users?tenant=acme&id=1",
            "parameter": "a",
            "scenarios": ["sql_error"],
            "raw_request": (
                "POST /api/v1/users?tenant=acme&id=1 HTTP/1.1\n"
                "Host: staging.example.org:443\n"
                "Content-Type: application/x-www-form-urlencoded\n"
                "\n"
                "a=1\nb=2"
            ),
        },
        scope,
    )
    assert res["requests"] >= 1
    assert any(body == b"a=1\nb=2" for _, body, _ in captured)

    # Mismatched Host header still rejected
    with pytest.raises(AssessmentInputError):
        run_assessment(
            {
                "url": "https://staging.example.org/api/v1/users?tenant=acme",
                "scenarios": ["headers"],
                "raw_request": "GET /api/v1/users?tenant=acme HTTP/1.1\r\nHost: evil.example.net\r\n\r\n",
            },
            scope,
        )


def test_wave2_multi_csp_redirect_host_prefix_and_200_sql_error(monkeypatch):
    scope = "## Разрешённые цели\n- https://staging.example.org/\n"
    spoof_prefix_mode = {"enabled": False}

    class ScenarioClient:
        def open(self, request, timeout):
            url = request.full_url
            if "/multi-csp" in url:
                resp = FakeResponse(
                    200,
                    {
                        "X-Content-Type-Options": "nosniff",
                        "Strict-Transport-Security": "max-age=31536000",
                    },
                    b"ok",
                )
                resp.headers["Content-Security-Policy"] = "default-src 'self'"
                resp.headers["content-security-policy"] = "frame-ancestors 'self'"
                return resp
            if "/redir" in url:
                next_val = parse_qs(urlsplit(url).query).get("next", [""])[0]
                if next_val:
                    loc = next_val.rstrip("/")
                    if spoof_prefix_mode["enabled"]:
                        loc = loc + ".evil.com/phish"
                    return FakeResponse(302, {"Location": loc}, b"")
                return FakeResponse(200, {}, b"ok")
            if "/sqli" in url:
                if "'" in parse_qs(urlsplit(url).query).get("q", [""])[0]:
                    return FakeResponse(
                        200,
                        {},
                        b"<div>You have an error in your SQL syntax; check the manual</div>",
                    )
                return FakeResponse(200, {}, b"<div>search ok</div>")
            return FakeResponse(200, {}, b"ok")

    @contextmanager
    def scen_opener():
        yield ScenarioClient()

    monkeypatch.setattr(assessment_runner, "_opener", scen_opener)

    res_csp = run_assessment(
        {"url": "https://staging.example.org/multi-csp", "scenarios": ["headers"]},
        scope,
    )
    assert res_csp["results"][0]["status"] == "clear"
    assert res_csp["findings"] == []

    # Exact external scheme+host without trailing '/' is flagged
    res_redir = run_assessment(
        {"url": "https://staging.example.org/redir", "parameter": "next", "scenarios": ["redirect"]},
        scope,
    )
    assert res_redir["results"][0]["status"] == "finding"
    assert res_redir["findings"]

    # Subdomain/host-prefix extension must NOT false-positive
    spoof_prefix_mode["enabled"] = True
    res_redir_spoof = run_assessment(
        {"url": "https://staging.example.org/redir", "parameter": "next", "scenarios": ["redirect"]},
        scope,
    )
    assert res_redir_spoof["results"][0]["status"] == "clear"
    assert res_redir_spoof["findings"] == []

    res_sqli = run_assessment(
        {"url": "https://staging.example.org/sqli?q=hi", "parameter": "q", "scenarios": ["sql_error"]},
        scope,
    )
    assert res_sqli["results"][0]["status"] == "finding"
    assert res_sqli["findings"]


def test_path_null_byte_and_optional_target_scope_for_mutations(fake_http):
    assert assessment_runner._safe_path("/app/%00") is False
    assert assessment_runner._safe_path("/app/%2500/admin") is False
    assert assessment_runner._safe_path("/app/file%00.txt") is False

    scope = "## Разрешённые цели\n- https://staging.example.org/search\n"
    with pytest.raises(AssessmentInputError):
        run_assessment({"url": "https://staging.example.org/search/%00", "scenarios": ["headers"]}, scope)

    # POST checks and comparisons succeed without ## Разрешённые изменения (both with target-only SCOPE and empty SCOPE)
    for cur_scope in ("", scope):
        res_post = run_assessment({
            "url": "https://staging.example.org/search",
            "request_method": "POST",
            "parameter_location": "form",
            "body": "q=1",
            "parameter": "q",
            "scenarios": ["reflection"],
        }, cur_scope)
        assert res_post["requests"] >= 1
        res_cmp = run_access_comparison({
            "url": "https://staging.example.org/search",
            "request_method": "POST",
            "parameter_location": "json",
            "body": '{"id":1}',
            "owner": {"authorization": "Bearer a"},
            "other": {"authorization": "Bearer b"},
        }, cur_scope)
        assert res_cmp["requests"] >= 2

    fake_http.clear()
    # Optional ## allowed targets allowlist still restricts mismatched query when populated
    english_scope = "## allowed targets\n- https://staging.example.org/search?tenant=acme\n"
    with pytest.raises(AssessmentInputError, match="Разрешённые цели"):
        run_assessment({
            "url": "https://staging.example.org/search?tenant=other",
            "request_method": "POST",
            "parameter_location": "form",
            "body": "q=1",
            "parameter": "q",
            "scenarios": ["reflection"],
        }, english_scope)
    assert fake_http == []

    res = run_access_comparison({
        "url": "https://staging.example.org/search?id=7&tenant=acme",
        "request_method": "POST",
        "parameter_location": "json",
        "body": '{"id":7}',
        "owner": {"authorization": "Bearer a"},
        "other": {"authorization": "Bearer b"},
    }, english_scope)
    assert res["requests"] == 2
    assert res["findings"][0]["rule"] == "active.access-comparison"


def test_access_comparison_handles_204_and_volatile_json_keys(monkeypatch):
    mode = {"kind": "empty204"}

    class Client:
        def __init__(self):
            self.idx = 0

        def open(self, request, timeout):
            self.idx += 1
            if mode["kind"] == "empty204":
                return FakeResponse(204, {}, b"")
            if mode["kind"] == "volatile_same":
                return FakeResponse(
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps({
                        "account": {"id": 7, "role": "admin"},
                        "timestamp": f"2026-01-0{self.idx}",
                        "request_id": f"req-{self.idx}",
                        "trace-id": f"tr-{self.idx}",
                        "nonce": f"n-{self.idx}",
                    }).encode(),
                )
            body = {"account": {"id": 7}} if self.idx == 1 else {"error": "forbidden"}
            return FakeResponse(
                200,
                {"Content-Type": "application/json"},
                json.dumps({**body, "timestamp": f"2026-01-0{self.idx}"}).encode(),
            )

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/admin/action\n"

    res_204 = run_access_comparison({
        "url": "https://staging.example.org/admin/action",
        "access_kind": "function",
        "owner": {"authorization": "Bearer admin"},
        "other": {"authorization": "Bearer user"},
    }, scope)
    assert res_204["results"][0]["status"] == "finding"
    assert res_204["findings"][0]["rule"] == "active.function-access"

    mode["kind"] = "volatile_same"
    res_json = run_access_comparison({
        "url": "https://staging.example.org/admin/action",
        "owner": {"authorization": "Bearer admin"},
        "other": {"authorization": "Bearer user"},
    }, scope)
    assert res_json["results"][0]["status"] == "finding"
    assert res_json["findings"][0]["rule"] == "active.access-comparison"

    mode["kind"] = "different"
    res_diff = run_access_comparison({
        "url": "https://staging.example.org/admin/action",
        "owner": {"authorization": "Bearer admin"},
        "other": {"authorization": "Bearer user"},
    }, scope)
    assert res_diff["results"][0]["status"] == "clear"
    assert res_diff["findings"] == []


@pytest.mark.parametrize("bad_ip", [
    "169.254.169.254",
    "100.64.0.1",
    "fd00:ec2::254",
    "fe80::1",
    "0.0.0.0",
    "224.0.0.1",
    "240.0.0.1",
    "fec0::1",
])
def test_ssrf_blocks_disallowed_resolved_ips_without_socket_connect(monkeypatch, bad_ip):
    import socket
    from qwen_ui_server import http_client

    connect_calls = []

    class FailSocket:
        def __init__(self, *args, **kwargs):
            pass

        def settimeout(self, *_args):
            pass

        def connect(self, addr):
            connect_calls.append(addr)
            raise AssertionError("socket.connect must not be called for blocked IP")

        def close(self):
            pass

    family = socket.AF_INET6 if ":" in bad_ip else socket.AF_INET
    sockaddr = (bad_ip, 80, 0, 0) if ":" in bad_ip else (bad_ip, 80)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(family, socket.SOCK_STREAM, 6, "", sockaddr)])
    monkeypatch.setattr(socket, "socket", FailSocket)

    opener = http_client.build_safe_opener(raise_on_redirect=False, enforce_ssrf=True)
    with pytest.raises(http_client.SSRFBlockedError):
        opener.open("http://app.example.com/api", timeout=1.0)

    res = run_assessment(
        {"url": "http://app.example.com/api", "scenarios": ["headers", "cors"]},
        "",
    )
    assert [item["status"] for item in res["results"]] == ["error", "error"]
    assert "SSRF" in res["results"][0]["detail"] or "заблокирован" in res["results"][0]["detail"]
    assert res["results"][0]["detail"] == res["results"][1]["detail"]
    assert res["findings"] == []
    assert connect_calls == []


def test_ssrf_literal_blocking_dns_pinning_and_local_private_defaults(monkeypatch):
    import socket
    from qwen_ui_server import http_client

    # Disallowed metadata/obfuscated/unspecified/multicast literals fail closed before network
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://[fd00:ec2::254]/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0x7f000001/admin",
        "http://0.0.0.0/status",
        "http://224.0.0.1/status",
    ):
        with pytest.raises(AssessmentInputError):
            run_assessment({"url": bad_url, "scenarios": ["headers"]}, "")
        scope_for_bad = f"## Разрешённые цели\n- {bad_url}\n"
        with pytest.raises(AssessmentInputError):
            run_assessment({"url": bad_url, "scenarios": ["headers"]}, scope_for_bad)

    connected_addrs = []

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            self.buf = io.BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
                b"Referrer-Policy: strict-origin-when-cross-origin\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Content-Length: 2\r\n"
                b"Connection: close\r\n\r\nok"
            )

        def settimeout(self, *_args):
            pass

        def setsockopt(self, *_args):
            pass

        def connect(self, addr):
            connected_addrs.append(addr)

        def sendall(self, _data):
            pass

        def makefile(self, mode, *_args, **_kwargs):
            return self.buf

        def close(self):
            pass

    # Loopback and private LAN IPs + private LAN hostnames work by default WITHOUT SCOPE.md opt-in
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 80))])
    monkeypatch.setattr(socket, "socket", FakeSocket)
    res_priv_literal = run_assessment(
        {"url": "http://10.0.0.5/internal", "scenarios": ["headers"], "authorization": "Bearer lan-tok"},
        "",
    )
    assert res_priv_literal["results"][0]["status"] == "clear"
    assert connected_addrs == [("10.0.0.5", 80)]

    connected_addrs.clear()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 80))])
    res_priv_host = run_assessment(
        {"url": "http://internal.example.local/api", "scenarios": ["headers"]},
        "",
    )
    assert connected_addrs == [("10.1.2.3", 80)]
    assert res_priv_host["results"][0]["status"] == "clear"

    # Plaintext HTTP with Authorization is allowed on private LAN IP literals, blocked on public hosts
    with pytest.raises(AssessmentInputError, match="HTTPS"):
        run_assessment(
            {"url": "http://app.example.com/api", "scenarios": ["headers"], "authorization": "Bearer sec"},
            "",
        )

    # DNS rebinding across requests: 1st connects to pinned 93.184.216.34, 2nd rebinds to metadata 169.254.169.254 and blocks
    connected_addrs.clear()
    dns_calls = []
    dns_answers = [
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    ]

    def fake_getaddrinfo(host, port, *args, **kwargs):
        dns_calls.append((host, port))
        return dns_answers.pop(0)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    res = run_assessment(
        {"url": "http://app.example.com/search?q=1", "scenarios": ["headers", "cors"]},
        "## Разрешённые цели\n- http://app.example.com/search\n",
    )
    assert connected_addrs == [("93.184.216.34", 80)]
    assert len(dns_calls) == 2
    assert res["results"][0]["status"] == "clear"
    assert res["results"][1]["status"] == "error"

    # Explicit metadata IP 169.254.169.254 remains blocked even with allow-private opt-in section
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))])
    res_meta = run_assessment(
        {"url": "http://internal.example.local/api", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://internal.example.local/api\n## allow private ips\n- internal.example.local\n",
    )
    assert res_meta["results"][0]["status"] == "error"

    # Metadata hostname mapped to 127.0.0.1 is still blocked by SSRF policy
    connected_addrs.clear()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))])
    opener = http_client.build_safe_opener(raise_on_redirect=False, enforce_ssrf=True)
    with pytest.raises(http_client.SSRFBlockedError):
        opener.open("http://metadata.google.internal/computeMetadata/v1/", timeout=1.0)
    assert connected_addrs == []
    assert isinstance(http_client.SSRFBlockedError("x"), ValueError)


def test_real_threading_http_server_loopback_and_localhost_pass():
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/empty":
                self.send_response(204)
                self.end_headers()
                return
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    with local_http_server(Handler) as (_server, base, port):
        ip_url = f"{base}/empty"
        res_ip = run_access_comparison(
            {
                "url": ip_url,
                "access_kind": "function",
                "owner": {"authorization": "Bearer tok-1"},
                "other": {"authorization": "Bearer tok-2"},
            },
            f"## Разрешённые цели\n- {ip_url}\n",
        )
        assert res_ip["requests"] == 2
        assert res_ip["findings"][0]["rule"] == "active.function-access"

        local_url = f"http://localhost:{port}/"
        res_local = run_assessment(
            {"url": local_url, "scenarios": ["headers"]},
            f"## Разрешённые цели\n- {local_url}\n",
        )
        assert res_local["requests"] == 1
        assert res_local["results"][0]["status"] == "finding"



@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_put_patch_delete_work_without_mutation_grant_and_enforce_optional_targets(monkeypatch, method):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            if request.data:
                payload = json.loads(request.data)
                val = payload["q"]
            else:
                val = parse_qs(urlsplit(request.full_url).query, keep_blank_values=True).get("q", [""])[0]
            return FakeResponse(200, {"Content-Type": "text/html"}, f"<p>{val}</p>".encode())

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    url = "https://staging.example.org/items/7"
    target_only_scope = f"## Разрешённые цели\n- {url}\n"
    mismatched_scope = "## Разрешённые цели\n- https://staging.example.org/other\n"

    payload = (
        {"url": f"{url}?q=init", "request_method": method, "parameter": "q", "scenarios": ["reflection"]}
        if method == "DELETE"
        else {
            "url": url,
            "request_method": method,
            "parameter_location": "json",
            "body": '{"q":"init","keep":"ok"}',
            "parameter": "q",
            "scenarios": ["reflection"],
        }
    )

    with pytest.raises(AssessmentInputError, match="Разрешённые цели"):
        run_assessment(payload, mismatched_scope)
    assert calls == []

    with pytest.raises(AssessmentInputError, match="GET"):
        run_assessment({**payload, "scenarios": ["headers"]}, target_only_scope)
    assert calls == []

    # Works with empty SCOPE.md and with target-only SCOPE.md (no ## Разрешённые изменения needed)
    res_no_scope = run_assessment(payload, "")
    assert res_no_scope["method"] == method
    assert res_no_scope["requests"] == len(calls) == 2

    calls.clear()
    res = run_assessment(payload, target_only_scope)
    assert res["method"] == method
    assert res["requests"] == len(calls) == 2
    assert all(call.get_method() == method for call in calls)
    assert res["findings"][0]["rule"] == "active.reflection"


def test_custom_headers_and_widened_replay_headers_enforce_smuggling_and_https(monkeypatch):
    calls = []

    class Client:
        def open(self, request, timeout):
            calls.append(request)
            return FakeResponse(200, {"Content-Type": "text/html"}, b"<html>ok</html>")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    url = "https://staging.example.org/items"
    scope = f"## Разрешённые цели\n- {url}\n## Разрешённые изменения\n- {url}\n"

    for bad_headers in [
        "not-a-dict",
        {"Host": "evil.example.org"},
        {"Connection": "keep-alive"},
        {"Transfer-Encoding": "chunked"},
        {"Content-Length": "10"},
        {"Proxy-Authorization": "Basic abc"},
        {"X-HTTP-Method-Override": "DELETE"},
        {"Authorization": "Bearer x"},
        {"Cookie": "a=1"},
        {"X-Test": "ok\r\nInjected: 1"},
        {"X-Bad\nName": "1"},
        {"X-Tenant-ID": "1", "x-tenant-id": "2"},
    ]:
        with pytest.raises(AssessmentInputError):
            run_assessment({"url": url, "scenarios": ["headers"], "custom_headers": bad_headers}, scope)
    assert calls == []

    # Sensitive custom header blocked on plain non-loopback HTTP
    with pytest.raises(AssessmentInputError, match="HTTPS"):
        run_assessment(
            {
                "url": "http://staging.example.org/items",
                "scenarios": ["headers"],
                "custom_headers": {"X-API-Key": "secret-key"},
            },
            "## Разрешённые цели\n- http://staging.example.org/items\n",
        )
    assert calls == []

    # Safe custom headers + widened raw_request replay headers work; sensitive headers omitted on OPTIONS/TRACE
    raw = (
        "GET /items HTTP/1.1\r\n"
        "Host: staging.example.org\r\n"
        "X-Tenant-ID: tenant-a\r\n"
        "X-Untrusted: drop-me\r\n"
        "\r\n"
    )
    res = run_assessment(
        {
            "url": url,
            "raw_request": raw,
            "scenarios": ["headers", "cors", "trace"],
            "custom_headers": {
                "X-API-Key": "secret-api-key",
                "X-Auth-Token": "tok-123",
                "Origin": "https://app.example.org",
                "Accept": "application/json",
            },
        },
        scope,
    )
    assert res["requests"] == len(calls) == 7
    get_hdrs = {k.lower(): v for k, v in calls[0].header_items()}
    assert get_hdrs["x-tenant-id"] == "tenant-a"
    assert get_hdrs["x-api-key"] == "secret-api-key"
    assert get_hdrs["x-auth-token"] == "tok-123"
    assert get_hdrs["accept"] == "application/json"
    assert "x-untrusted" not in get_hdrs
    non_get_calls = [c for c in calls if c.get_method() in ("OPTIONS", "TRACE")]
    assert len(non_get_calls) == 2
    for non_get in non_get_calls:
        hdrs = {k.lower(): v for k, v in non_get.header_items()}
        assert "x-api-key" not in hdrs
        assert "x-auth-token" not in hdrs
    assert "secret-api-key" not in json.dumps(res)
    assert "tok-123" not in json.dumps(res)


def test_access_comparison_unauth_cross_id_bola_and_verb_tampering(monkeypatch):
    scenario = {"mode": "unauth_open"}

    class Client:
        def open(self, request, timeout):
            auth = request.headers.get("Authorization", "")
            method = request.get_method()
            override = request.headers.get("X-http-method-override", "")
            path = urlsplit(request.full_url).path

            if scenario["mode"] == "unauth_open":
                if not auth:
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"item":"secret"}')
                if auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"item":"secret"}')
                return FakeResponse(403, body=b'{"error":"denied"}')

            if scenario["mode"] == "cross_bola_vuln":
                return FakeResponse(200, {"Content-Type": "application/json"}, json.dumps({"path": path}).encode())

            if scenario["mode"] == "cross_bola_safe":
                if path.endswith("/1") and auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":1}')
                if path.endswith("/2") and auth == "Bearer other":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":2}')
                return FakeResponse(403, body=b'{"error":"forbidden"}')

            if scenario["mode"] == "verb_alt_bypass":
                if method == "POST" and auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"action":"ok"}')
                if method == "GET" and auth == "Bearer other":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"action":"ok"}')
                return FakeResponse(403, body=b'{"error":"forbidden"}')

            if scenario["mode"] == "override_bypass":
                if method == "DELETE" and auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"deleted":true}')
                if method == "POST" and override == "DELETE" and auth == "Bearer other":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"deleted":true}')
                return FakeResponse(403, body=b'{"error":"forbidden"}')

            return FakeResponse(403, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    base_scope = (
        "## Разрешённые цели\n- https://staging.example.org/api/\n"
        "## Разрешённые изменения\n- https://staging.example.org/api/items/1\n"
        "- https://staging.example.org/api/items/2\n"
        "- https://staging.example.org/api/admin/action\n"
    )

    # 1. include_unauth catches missing authentication even when other account gets 403
    res_unauth = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "include_unauth": True,
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        base_scope,
    )
    assert res_unauth["requests"] == 3
    assert [obs["role"] for obs in res_unauth["comparison"]] == ["owner", "other", "unauth"]
    assert res_unauth["findings"][0]["rule"] == "active.access-comparison"

    # 2. Cross-ID BOLA (other_url) detects cross-resource access and reports clear when properly isolated
    scenario["mode"] = "cross_bola_vuln"
    res_cross_vuln = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "other_url": "https://staging.example.org/api/items/2",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        base_scope,
    )
    assert res_cross_vuln["requests"] == 4
    assert len(res_cross_vuln["findings"]) >= 1
    assert res_cross_vuln["findings"][0]["rule"] == "active.access-comparison"

    scenario["mode"] = "cross_bola_safe"
    res_cross_safe = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "other_url": "https://staging.example.org/api/items/2",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        base_scope,
    )
    assert res_cross_safe["requests"] == 4
    assert res_cross_safe["findings"] == []
    assert res_cross_safe["results"][0]["status"] == "clear"

    # 3. Verb tampering: alternate GET bypass on POST function endpoint
    scenario["mode"] = "verb_alt_bypass"
    res_alt = run_access_comparison(
        {
            "url": "https://staging.example.org/api/admin/action",
            "access_kind": "function",
            "request_method": "POST",
            "body": '{"do":"x"}',
            "parameter_location": "json",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        base_scope,
    )
    assert res_alt["requests"] == 3
    assert res_alt["findings"][0]["rule"] == "active.function-access"

    # 4. X-HTTP-Method-Override bypass on DELETE function endpoint (with mutation grant)
    scenario["mode"] = "override_bypass"
    res_ov = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "access_kind": "function",
            "request_method": "DELETE",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        base_scope,
    )
    assert res_ov["requests"] == 4
    assert res_ov["findings"][0]["rule"] == "active.function-access"
    assert "X-HTTP-Method-Override" in res_ov["findings"][0]["evidence"]


def test_canonical_assessment_catalog_consistency():
    from qwen_ui_server import api_assessment

    cat_runner = assessment_runner.get_assessment_catalog()
    cat_api = api_assessment.get_assessment_catalog()
    assert cat_runner == cat_api
    assert cat_runner["version"] == 2
    assert tuple(cat_runner["http"]["scenarios"]) == assessment_runner.SCENARIOS
    assert tuple(cat_runner["http"]["request_methods"]) == assessment_runner.SUPPORTED_METHODS
    assert tuple(cat_runner["http"]["parameter_locations"]) == assessment_runner.PARAMETER_LOCATIONS
    assert tuple(cat_runner["http"]["get_only_scenarios"]) == assessment_runner.GET_ONLY_SCENARIOS
    assert tuple(cat_runner["access"]["access_kinds"]) == assessment_runner.ACCESS_KINDS
    assert tuple(cat_runner["api"]["checks"]) == api_assessment.API_CHECKS
    assert tuple(cat_runner["api"]["mutating_checks"]) == api_assessment.API_MUTATING_CHECKS
    assert cat_runner["limits"]["max_api_requests"] == api_assessment.MAX_API_REQUESTS == 16


def test_format_fetch_error_maps_tls_dns_timeout_and_hides_paths(monkeypatch):
    import http.client
    import socket
    import ssl
    from urllib.error import URLError

    samples = [
        (
            ssl.SSLCertVerificationError(1, "verify failed at /etc/ssl/private/secret.pem"),
            "TLS",
            ("/etc/ssl", "secret.pem"),
        ),
        (
            URLError(ssl.SSLError("handshake failed /home/admin/client.key")),
            "TLS",
            ("/home/admin", "client.key"),
        ),
        (
            socket.gaierror(-2, "Name or service not known: db.internal.corp"),
            "DNS",
            ("db.internal.corp",),
        ),
        (
            URLError(socket.gaierror(-3, "Temporary failure for secret-host.local")),
            "DNS",
            ("secret-host.local",),
        ),
        (TimeoutError("timed out on 10.0.0.9"), "таймаут", ("10.0.0.9",)),
        (URLError(TimeoutError("connect timed out")), "таймаут", ()),
        (ConnectionRefusedError("refused /var/run/sock"), "отклонила", ("/var/run/sock",)),
        (ConnectionResetError("reset by peer"), "разорвала", ()),
        (http.client.IncompleteRead(b"partial-secret"), "IncompleteRead", ("partial-secret",)),
    ]
    for exc, expected_token, forbidden in samples:
        formatted = assessment_runner._format_fetch_error(exc)
        assert expected_token.lower() in formatted.lower()
        assert len(formatted) <= 240
        for bad in forbidden:
            assert bad not in formatted

    class FailingClient:
        def __init__(self, exc):
            self.exc = exc

        def open(self, request, timeout):
            raise self.exc

    for net_exc, keyword in (
        (URLError(ssl.SSLError("bad cert /etc/secret.pem")), "TLS"),
        (URLError(socket.gaierror(-2, "internal.corp")), "DNS"),
    ):
        @contextmanager
        def fail_opener(e=net_exc):
            yield FailingClient(e)

        monkeypatch.setattr(assessment_runner, "_opener", fail_opener)
        res = run_assessment(
            {"url": "https://staging.example.org/api/items", "scenarios": ["headers", "cors"]},
            "## Разрешённые цели\n- https://staging.example.org/\n",
        )
        assert [r["status"] for r in res["results"]] == ["error", "error"]
        assert keyword in res["results"][0]["detail"]
        assert "/etc/secret.pem" not in res["results"][0]["detail"]
        assert "internal.corp" not in res["results"][0]["detail"]
        assert res["results"][0]["diagnostics"]["status"] is None
        assert res["results"][0]["diagnostics"]["bytes"] == 0


def test_dynamic_per_read_socket_timeout_and_live_trickle_server(monkeypatch):
    import threading
    import time as real_time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    # 1. Verify raw _sock.settimeout() is tightened dynamically before each read(8192) chunk
    recorded_timeouts = []

    class RecordingSock:
        def settimeout(self, value):
            recorded_timeouts.append(value)

    class ChunkedRaw:
        def __init__(self):
            self._sock = RecordingSock()
            self.reads = 0

        def read(self, _size):
            self.reads += 1
            real_time.sleep(0.03)
            if self.reads <= 3:
                return b"chunk-"
            return b""

    class ChunkedResponse:
        status = 200
        headers = Message()

        def __init__(self):
            self.fp = SimpleNamespace(raw=ChunkedRaw())

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, size):
            return self.fp.raw.read(size)

        def getcode(self):
            return 200

    class ChunkClient:
        def open(self, request, timeout):
            return ChunkedResponse()

    @contextmanager
    def chunk_opener():
        yield ChunkClient()

    monkeypatch.setattr(assessment_runner, "_opener", chunk_opener)
    res_ok = run_assessment(
        {"url": "https://staging.example.org/stream", "scenarios": ["trace"]},
        "## Разрешённые цели\n- https://staging.example.org/stream\n",
        request_deadline_seconds=0.8,
        deadline_seconds=2.0,
    )
    assert res_ok["results"][0]["status"] == "clear"
    assert len(recorded_timeouts) >= 3
    assert all(0.05 <= t <= 5.0 for t in recorded_timeouts)
    assert recorded_timeouts[1] < recorded_timeouts[0]
    assert recorded_timeouts[2] < recorded_timeouts[1]

    # 2. Live ThreadingHTTPServer trickle stall interrupted by dynamic per-read socket timeout via real _opener()
    monkeypatch.undo()
    release_stall = threading.Event()

    class TrickleHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "4096")
            self.end_headers()
            self.wfile.write(b"<html>start")
            self.wfile.flush()
            release_stall.wait(timeout=1.5)

        def log_message(self, *_args):
            return

    with local_http_server(TrickleHandler) as (_server, base, _port):
        try:
            t0 = real_time.monotonic()
            res_stall = run_assessment(
                {"url": f"{base}/slow", "parameter": "q", "scenarios": ["reflection"]},
                f"## Разрешённые цели\n- {base}/slow\n",
                request_deadline_seconds=0.14,
                deadline_seconds=0.35,
            )
            elapsed = real_time.monotonic() - t0
            assert elapsed < 0.55
            assert res_stall["results"][0]["status"] == "error"
            assert "лимит" in res_stall["results"][0]["detail"].lower() or "таймаут" in res_stall["results"][0]["detail"].lower()
            assert res_stall["results"][0]["diagnostics"]["status"] is None
        finally:
            release_stall.set()


def test_active_and_access_diagnostics_owasp_cwe_and_zero_secrets(monkeypatch):
    mode = {"kind": "http_json"}

    class Client:
        def __init__(self):
            self.seq = 0

        def open(self, request, timeout):
            self.seq += 1
            parsed = urlsplit(request.full_url)
            q_val = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
            if mode["kind"] == "http_json":
                if request.get_method() == "OPTIONS":
                    return FakeResponse(
                        204,
                        {
                            "Access-Control-Allow-Origin": request.headers.get("Origin", ""),
                            "Access-Control-Allow-Credentials": "true",
                        },
                    )
                if request.get_method() == "TRACE":
                    marker = request.headers.get("X-qwen-audit", "")
                    return FakeResponse(200, {"Content-Type": "message/http"}, f"X-Qwen-Audit: {marker}".encode())
                if q_val.startswith("https://audit-"):
                    return FakeResponse(302, {"Location": q_val}, b"")
                if "\r\nX-Qwen-Audit-" in q_val:
                    m = re.search(r"\r\n(X-Qwen-Audit-[0-9a-f]+): (audit-[0-9a-f]+)", q_val)
                    if m:
                        return FakeResponse(200, {m.group(1): m.group(2)}, b"")
                if q_val.endswith("'"):
                    return FakeResponse(
                        500,
                        {"Content-Type": "application/json"},
                        json.dumps({
                            "error": "SQL syntax error near '",
                            "debug_trace": "secret-val",
                            "timestamp": f"ts-{self.seq}",
                        }).encode(),
                    )
                return FakeResponse(
                    200,
                    {"Content-Type": "application/json; charset=utf-8"},
                    json.dumps({
                        "items": [1],
                        "legacy_flag": True,
                        "timestamp": f"ts-{self.seq}",
                        "request_id": f"req-{self.seq}",
                    }).encode(),
                )
            auth = request.headers.get("Authorization", "")
            if not auth:
                return FakeResponse(
                    200,
                    {"Content-Type": "application/json"},
                    b'{"id":7,"role":"owner","secret_note":"owner-secret-val","owner_only":1}',
                )
            if auth == "Bearer owner-tok":
                return FakeResponse(
                    200,
                    {"Content-Type": "application/json"},
                    b'{"id":7,"role":"owner","secret_note":"owner-secret-val","owner_only":1}',
                )
            return FakeResponse(
                403,
                {"Content-Type": "application/json"},
                b'{"id":7,"role":"guest","denied_reason":"forbidden","extra_err":true}',
            )

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    res_http = run_assessment(
        {
            "url": "https://staging.example.org/search?q=ok&token=query-secret",
            "parameter": "q",
            "scenarios": ["headers", "cors", "redirect", "sql_error", "header_injection", "trace"],
            "authorization": "Bearer super-secret-jwt",
            "cookie": "sid=top-secret-cookie",
            "custom_headers": {"X-API-Key": "custom-secret-key"},
        },
        "## Разрешённые цели\n- https://staging.example.org/search\n",
    )
    assert len(res_http["results"]) == 6
    for item in res_http["results"]:
        diag = item["diagnostics"]
        assert set(diag.keys()) >= {"method", "path", "status", "content_type", "bytes", "duration_ms", "owasp_api", "cwe"}
        assert diag["path"] == "/search"
        assert "query-secret" not in json.dumps(diag)
        assert isinstance(diag["duration_ms"], int) and diag["duration_ms"] >= 0
    sql_res = next(r for r in res_http["results"] if r["scenario"] == "sql_error")
    bvp = sql_res["diagnostics"]["baseline_vs_probe"]
    assert bvp["baseline_status"] == 200
    assert bvp["probe_status"] == 500
    assert bvp["added_keys"] == ["debug_trace", "error"]
    assert bvp["removed_keys"] == ["items", "legacy_flag"]
    assert bvp["changed_keys"] == []
    assert "timestamp" not in json.dumps(bvp)
    assert "secret-val" not in json.dumps(bvp)
    for sc in ("headers", "cors", "redirect", "header_injection", "trace"):
        r = next(x for x in res_http["results"] if x["scenario"] == sc)
        assert "baseline_vs_probe" not in r["diagnostics"]

    findings_by_rule = {f["rule"]: f for f in res_http["findings"]}
    assert findings_by_rule["active.sql-error"]["owasp_api"] == "API8:2023"
    assert findings_by_rule["active.sql-error"]["cwe"] == "CWE-89"
    assert findings_by_rule["active.cors"]["cwe"] == "CWE-942"
    assert findings_by_rule["active.redirect"]["cwe"] == "CWE-601"
    assert findings_by_rule["active.header-injection"]["cwe"] == "CWE-113"
    assert findings_by_rule["active.trace"]["cwe"] == "CWE-693"
    dumped = json.dumps(res_http)
    for sec in ("super-secret-jwt", "top-secret-cookie", "custom-secret-key", "query-secret", "secret-val"):
        assert sec not in dumped

    mode["kind"] = "access"
    res_acc_diff = run_access_comparison(
        {
            "url": "https://staging.example.org/api/users/7?api_key=leak",
            "include_unauth": False,
            "owner": {"authorization": "Bearer owner-tok"},
            "other": {"authorization": "Bearer other-tok"},
        },
        "## Разрешённые цели\n- https://staging.example.org/api/\n",
    )
    diff_diag = res_acc_diff["results"][0]["diagnostics"]
    assert diff_diag["path"] == "/api/users/7"
    assert diff_diag["status"] == 403
    assert diff_diag["baseline_vs_probe"]["baseline_status"] == 200
    assert diff_diag["baseline_vs_probe"]["probe_status"] == 403
    assert diff_diag["baseline_vs_probe"]["added_keys"] == ["denied_reason", "extra_err"]
    assert diff_diag["baseline_vs_probe"]["removed_keys"] == ["owner_only", "secret_note"]
    assert diff_diag["baseline_vs_probe"]["changed_keys"] == ["role"]

    res_acc = run_access_comparison(
        {
            "url": "https://staging.example.org/api/users/7?api_key=leak",
            "include_unauth": True,
            "owner": {"authorization": "Bearer owner-tok"},
            "other": {"authorization": "Bearer other-tok"},
        },
        "## Разрешённые цели\n- https://staging.example.org/api/\n",
    )
    acc_diag = res_acc["results"][0]["diagnostics"]
    assert acc_diag["path"] == "/api/users/7"
    assert acc_diag["status"] == 200
    assert acc_diag["baseline_vs_probe"]["baseline_status"] == 200
    assert acc_diag["baseline_vs_probe"]["probe_status"] == 200
    assert res_acc["findings"][0]["owasp_api"] == "API2:2023"
    assert res_acc["findings"][0]["cwe"] == "CWE-287"
    for sec in ("owner-tok", "other-tok", "owner-secret-val", "unauth-secret-val"):
        assert sec not in json.dumps(res_acc)


def test_live_threading_server_multi_csp_and_mutating_methods():
    from http.server import BaseHTTPRequestHandler

    class LiveHandler(BaseHTTPRequestHandler):
        def _send(self, status, content_type, body, extra_headers=None):
            self.send_response(status)
            if content_type:
                self.send_header("Content-Type", content_type)
            for k, v in (extra_headers or []):
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self):
            parsed = urlsplit(self.path)
            if parsed.path == "/multi-csp":
                self._send(
                    200,
                    "text/html",
                    b"<html><body>secure</body></html>",
                    [
                        ("Content-Security-Policy", "default-src 'self'"),
                        ("Content-Security-Policy", "frame-ancestors 'self'"),
                        ("X-Content-Type-Options", "nosniff"),
                        ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ],
                )
                return
            if parsed.path == "/admin/op":
                auth = self.headers.get("Authorization", "")
                if auth == "Bearer other-secret":
                    self._send(200, "application/json", b'{"action":"done"}')
                    return
                self._send(403, "application/json", b'{"error":"denied"}')
                return
            self._send(404, "application/json", b'{"error":"not found"}')

        def _handle_mutation(self):
            parsed = urlsplit(self.path)
            raw = self._read_body()
            if parsed.path == "/reflect":
                if raw:
                    val = json.loads(raw.decode("utf-8")).get("q", "")
                else:
                    val = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
                self._send(200, "text/html", f"<div>{val}</div>".encode("utf-8"))
                return
            if parsed.path == "/admin/op":
                auth = self.headers.get("Authorization", "")
                if auth == "Bearer owner-secret":
                    self._send(200, "application/json", b'{"action":"done"}')
                else:
                    self._send(403, "application/json", b'{"error":"denied"}')
                return
            self._send(404, "application/json", b"{}")

        def do_POST(self):
            self._handle_mutation()

        def do_PUT(self):
            self._handle_mutation()

        def do_PATCH(self):
            self._handle_mutation()

        def do_DELETE(self):
            self._handle_mutation()

        def log_message(self, *_args):
            return

    with local_http_server(LiveHandler) as (_server, base, _port):
        scope = (
            f"## Разрешённые цели\n- {base}/\n"
            f"## Разрешённые изменения\n- {base}/reflect\n- {base}/admin/op\n"
        )
        res_csp = run_assessment({"url": f"{base}/multi-csp", "scenarios": ["headers"]}, scope)
        assert res_csp["requests"] == 1
        assert res_csp["results"][0]["status"] == "clear"
        assert res_csp["findings"] == []
        assert res_csp["results"][0]["diagnostics"]["content_type"] == "text/html"
        assert res_csp["results"][0]["diagnostics"]["status"] == 200

        for m in ("POST", "PUT", "PATCH", "DELETE"):
            payload = (
                {"url": f"{base}/reflect?q=base", "request_method": m, "parameter": "q", "scenarios": ["reflection"]}
                if m == "DELETE"
                else {
                    "url": f"{base}/reflect",
                    "request_method": m,
                    "parameter_location": "json",
                    "body": '{"q":"base","keep":1}',
                    "parameter": "q",
                    "scenarios": ["reflection"],
                }
            )
            res_m = run_assessment(payload, scope)
            assert res_m["method"] == m
            assert res_m["requests"] == 2
            assert res_m["findings"][0]["rule"] == "active.reflection"
            assert res_m["findings"][0]["owasp_api"] == "API8:2023"
            assert res_m["findings"][0]["cwe"] == "CWE-79"
            assert res_m["results"][0]["diagnostics"]["method"] == m
            assert res_m["results"][0]["diagnostics"]["baseline_vs_probe"]["probe_status"] == 200

        res_bfla = run_access_comparison(
            {
                "url": f"{base}/admin/op",
                "access_kind": "function",
                "request_method": "PATCH",
                "parameter_location": "json",
                "body": '{"do":"run"}',
                "owner": {"authorization": "Bearer owner-secret"},
                "other": {"authorization": "Bearer other-secret"},
            },
            scope,
        )
        assert res_bfla["requests"] == 3
        assert res_bfla["findings"][0]["rule"] == "active.function-access"
        assert res_bfla["findings"][0]["owasp_api"] == "API5:2023"
        assert res_bfla["findings"][0]["cwe"] == "CWE-285"
        assert "owner-secret" not in json.dumps(res_bfla)
        assert "other-secret" not in json.dumps(res_bfla)


@pytest.mark.parametrize(
    "ip_str",
    ["fec0::1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1"],
)
def test_p0_ipv6_site_local_and_non_global_ips_blocked_by_classifier_and_ssrf(
    monkeypatch, ip_str
):
    import socket
    from urllib.error import URLError
    from urllib.request import Request

    from qwen_ui_server.http_client import build_safe_opener, classify_ip_address

    assert classify_ip_address(ip_str)[0] == "reserved"

    connected: list = []

    class ForbiddenSocket:
        def __init__(self, *_args, **_kwargs):
            raise AssertionError(f"socket should not connect for {ip_str}")

        def connect(self, addr):
            connected.append(addr)

    family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
    addr_tuple = (ip_str, 80, 0, 0) if family == socket.AF_INET6 else (ip_str, 80)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(family, socket.SOCK_STREAM, 6, "", addr_tuple)])
    monkeypatch.setattr(socket, "socket", ForbiddenSocket)

    opener = build_safe_opener(enforce_ssrf=True)
    with pytest.raises((URLError, ValueError)):
        opener.open(Request("http://app.example.com/status"), timeout=2.0)
    assert connected == []

    res = run_assessment(
        {"url": "http://app.example.com/search?q=1", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://app.example.com/search\n",
    )
    assert res["results"][0]["status"] == "error"
    assert connected == []


def test_p0_unified_sensitive_headers_blocked_on_http_and_stripped_in_unauth_access(
    monkeypatch,
):
    from qwen_ui_server.http_client import is_sensitive_header_name

    for hdr in ("X-Session-Id", "X-User-Token", "X-CSRF-Token", "Proxy-Authorization"):
        assert is_sensitive_header_name(hdr) is True
    assert is_sensitive_header_name("Accept") is False

    scope = "## Разрешённые цели\n- http://app.example.org/items\n- https://app.example.org/items\n"
    for bad_hdr in ("X-Session-Id", "X-User-Token"):
        with pytest.raises(AssessmentInputError, match="HTTPS"):
            run_assessment(
                {
                    "url": "http://app.example.org/items",
                    "scenarios": ["headers"],
                    "custom_headers": {bad_hdr: "secret-hdr-val"},
                },
                scope,
            )

    seen_calls: list[dict[str, str]] = []

    class Client:
        def open(self, request, timeout):
            hdrs = {k.lower(): v for k, v in request.header_items()}
            seen_calls.append(hdrs)
            if hdrs.get("authorization") == "Bearer owner-tok-123":
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}')
            if hdrs.get("authorization") == "Bearer other-tok-456":
                return FakeResponse(403, {"Content-Type": "application/json"}, b'{"error":"forbidden"}')
            if "x-session-id" in hdrs or "x-user-token" in hdrs or "authorization" in hdrs:
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}')
            return FakeResponse(401, {"Content-Type": "application/json"}, b'{"error":"unauthorized"}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    res = run_access_comparison(
        {
            "url": "https://app.example.org/items",
            "owner": {
                "authorization": "Bearer owner-tok-123",
                "custom_headers": {
                    "X-Session-Id": "sess-secret-111",
                    "X-User-Token": "usr-secret-222",
                    "X-View": "compact",
                },
            },
            "other": {
                "authorization": "Bearer other-tok-456",
            },
            "verb_tampering": False,
            "include_unauth": True,
        },
        scope,
    )
    assert len(seen_calls) == 3
    assert seen_calls[0]["x-session-id"] == "sess-secret-111"
    assert seen_calls[0]["x-user-token"] == "usr-secret-222"
    assert seen_calls[0]["x-view"] == "compact"
    unauth_call = seen_calls[2]
    assert "x-session-id" not in unauth_call
    assert "x-user-token" not in unauth_call
    assert "authorization" not in unauth_call
    assert unauth_call["x-view"] == "compact"
    assert all(r["status"] == "clear" for r in res["results"])


def test_p1_fetch_10s_deadline_converts_5s_timeout_to_assessment_timed_out(monkeypatch):
    from urllib.error import URLError

    open_calls = []

    class TimeoutClient:
        def open(self, request, timeout):
            assert timeout == pytest.approx(10.0, abs=1e-9)
            open_calls.append(request)
            raise URLError(TimeoutError("10s socket connect/read timed out"))

    @contextmanager
    def opener():
        yield TimeoutClient()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    res = run_assessment(
        {"url": "https://staging.example.org/search?q=ok", "parameter": "q", "scenarios": ["cors", "trace"]},
        "## Разрешённые цели\n- https://staging.example.org/search\n",
        request_deadline_seconds=10.0,
        deadline_seconds=30.0,
    )
    assert len(open_calls) == 1
    assert [r["status"] for r in res["results"]] == ["error", "error"]
    assert res["results"][0]["detail"] == res["results"][1]["detail"]


def test_p1_resolve_and_validate_host_dns_cancel_and_timeout(monkeypatch):
    import socket
    import threading
    import time as real_time

    from qwen_ui_server.http_client import RequestCancelledError, resolve_and_validate_host

    release_dns = threading.Event()
    started_dns = threading.Event()

    def slow_getaddrinfo(*_args, **_kwargs):
        started_dns.set()
        release_dns.wait(timeout=2.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    try:
        cancel_ev = threading.Event()
        timer = threading.Timer(0.04, cancel_ev.set)
        timer.start()
        t0 = real_time.monotonic()
        with pytest.raises(RequestCancelledError):
            resolve_and_validate_host("slow.example.com", 80, cancel_event=cancel_ev)
        assert real_time.monotonic() - t0 < 0.8
        assert started_dns.is_set()
        timer.join(timeout=1.0)

        t1 = real_time.monotonic()
        with pytest.raises(TimeoutError):
            resolve_and_validate_host("slow.example.com", 80, timeout=0.06)
        assert real_time.monotonic() - t1 < 0.8
    finally:
        release_dns.set()


def test_p1_setup_vars_embedded_json_post_setup_ip_and_max_http_requests(monkeypatch):
    import socket

    raw_subst = assessment_runner._substitute_json_text(
        '{"auth":"Bearer {{tok}}","id":"{{num}}","raw_n":{{num}}}',
        {"tok": 'ab"cd', "num": "7"},
        {"tok": 'ab"cd', "num": 7},
    )
    assert json.loads(raw_subst) == {"auth": 'Bearer ab"cd', "id": "7", "raw_n": 7}

    # Post-setup resolved private IP literal in SCOPE.md succeeds cleanly
    connected_addrs = []

    class FakeSocket:
        def __init__(self, *_a, **_kw):
            self.calls = 0

        def settimeout(self, *_a):
            pass

        def setsockopt(self, *_a):
            pass

        def connect(self, addr):
            connected_addrs.append(addr)

        def sendall(self, _data):
            pass

        def makefile(self, _mode, *_a, **_kw):
            if len(connected_addrs) == 1:
                body = b'{"ep":"users"}'
            else:
                body = b"<html>ok</html>"
            return io.BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + (f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
                + body
            )

        def close(self):
            pass

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host if host == "10.0.0.5" else "93.184.216.34", port))],
    )
    monkeypatch.setattr(socket, "socket", FakeSocket)

    res_setup_ip = run_assessment(
        {
            "url": "http://10.0.0.5/api/{{ep}}",
            "scenarios": ["headers"],
            "setup_request": {
                "url": "http://10.0.0.5/api/token",
                "extract": {"ep": "ep"},
            },
        },
        "## Разрешённые цели\n- http://10.0.0.5/api/\n",
    )
    assert connected_addrs == [("10.0.0.5", 80), ("10.0.0.5", 80)]
    assert res_setup_ip["results"][0]["status"] in ("clear", "finding")

    # MAX_HTTP_REQUESTS=8 enforced when setup_request + all 8 scenarios run
    monkeypatch.undo()
    sent_count = {"n": 0}

    class CountClient:
        def open(self, request, timeout):
            sent_count["n"] += 1
            if sent_count["n"] == 1:
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"qval":"seed"}')
            return FakeResponse(200, {"Content-Type": "text/html"}, b"<html>ok</html>")

    @contextmanager
    def count_opener():
        yield CountClient()

    monkeypatch.setattr(assessment_runner, "_opener", count_opener)
    res_budget = run_assessment(
        {
            "url": "https://staging.example.org/search?q={{qv}}",
            "parameter": "q",
            "scenarios": list(assessment_runner.SCENARIOS),
            "setup_request": {
                "url": "https://staging.example.org/seed",
                "extract": {"qv": "qval"},
            },
        },
        "## Разрешённые цели\n- https://staging.example.org/\n",
    )
    assert sent_count["n"] == assessment_runner.MAX_HTTP_REQUESTS == 8
    assert res_budget["requests"] == 8
    assert res_budget["results"][-1]["status"] == "inconclusive"


def test_p1_access_comparison_post_override_skip_error_capture_and_bvp_pairs(monkeypatch):
    calls = []
    mode = {"case": "post_no_override"}

    class Client:
        def open(self, request, timeout):
            calls.append((request.get_method(), request.full_url, dict(request.header_items())))
            auth = request.headers.get("Authorization", "")
            path = urlsplit(request.full_url).path
            if mode["case"] == "post_no_override":
                if auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"ok":true}')
                return FakeResponse(403, {"Content-Type": "application/json"}, b'{"err":"denied"}')
            if mode["case"] == "step4_err":
                if len(calls) == 1:
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":1}')
                if len(calls) == 2:
                    return FakeResponse(403, {"Content-Type": "application/json"}, b'{"err":"no"}')
                if len(calls) == 3:
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":2,"other_only":1}')
                raise OSError("step 4 failed")
            if mode["case"] == "cross_bola":
                if path.endswith("/1") and auth == "Bearer owner":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":1,"role":"owner"}')
                if path.endswith("/2"):
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"id":2,"item":"secret"}')
                return FakeResponse(403, {"Content-Type": "application/json"}, b'{"err":"no"}')
            return FakeResponse(403, body=b"{}")

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = (
        "## Разрешённые цели\n- https://staging.example.org/api/\n"
        "## Разрешённые изменения\n- https://staging.example.org/api/items/1\n"
    )

    # 1. POST access_kind="function" skips redundant POST+X-HTTP-Method-Override: POST
    res_no_ov = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "access_kind": "function",
            "request_method": "POST",
            "body": '{"a":1}',
            "parameter_location": "json",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        scope,
    )
    assert [c[0] for c in calls] == ["POST", "POST", "GET"]
    assert res_no_ov["requests"] == 3
    assert all(obs["role"] != "other_method_override" for obs in res_no_ov["comparison"])

    # 2. Step 4 error captures step 3 (resp_other_own = 200) instead of remaining stuck on step 2 (403)
    calls.clear()
    mode["case"] = "step4_err"
    res_err4 = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "other_url": "https://staging.example.org/api/items/2",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        scope,
    )
    assert res_err4["results"][0]["status"] == "error"
    assert res_err4["results"][0]["diagnostics"]["status"] == 200

    # 3. Cross-ID BOLA finding populates baseline_vs_probe from tested pair (other_own vs owner_on_other)
    calls.clear()
    mode["case"] = "cross_bola"
    res_bola = run_access_comparison(
        {
            "url": "https://staging.example.org/api/items/1",
            "other_url": "https://staging.example.org/api/items/2",
            "owner": {"authorization": "Bearer owner"},
            "other": {"authorization": "Bearer other"},
        },
        scope,
    )
    bvp_bola = res_bola["results"][0]["diagnostics"]["baseline_vs_probe"]
    assert res_bola["findings"][0]["rule"] == "active.access-comparison"
    assert bvp_bola["baseline_status"] == 200
    assert bvp_bola["probe_status"] == 200
    assert bvp_bola["added_keys"] == []


def test_p2_diff_json_nodes_traverses_arrays_and_nested_objects():
    from qwen_ui_server.probe_diagnostics import json_key_diff

    hdrs = {"content-type": "application/json"}
    root_a = b'[{"id": 1, "role": "user"}]'
    root_b = b'[{"id": 1, "role": "admin", "secret": "tok"}]'
    added, removed, changed = json_key_diff(hdrs, root_a, hdrs, root_b)
    assert added == ["[0].secret"]
    assert removed == []
    assert changed == ["[0].role"]

    nested_a = b'{"items": [{"name": "a"}], "meta": [1, 2]}'
    nested_b = b'{"items": [{"name": "b", "extra": true}], "meta": [1, 2, 3]}'
    n_added, n_removed, n_changed = json_key_diff(hdrs, nested_a, hdrs, nested_b)
    assert n_added == ["items[0].extra", "meta[2]"]
    assert n_removed == []
    assert n_changed == ["items[0].name"]


def test_p2_scope_policy_parsed_once_and_public_helpers(monkeypatch):
    from qwen_ui_server import scope_policy

    calls = []
    real_parse = scope_policy.parse_scope_policy

    def counted_parse(scope_text):
        calls.append(scope_text)
        return real_parse(scope_text)

    monkeypatch.setattr(scope_policy, "parse_scope_policy", counted_parse)
    monkeypatch.setattr(assessment_runner, "parse_scope_policy", counted_parse)

    class Client:
        def open(self, request, timeout):
            return FakeResponse(200, {"Content-Type": "application/json"}, b'{"ok": true}')

    @contextmanager
    def opener():
        yield Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)

    scope = "## Разрешённые цели\n- https://staging.example.org/\n## Разрешённые изменения\n- https://staging.example.org/search\n"
    res = run_assessment(
        {
            "url": "https://staging.example.org/search?q=one",
            "scenarios": ["headers", "cors", "reflection", "sql_error"],
            "parameter": "q",
        },
        scope,
    )
    assert res["requests"] >= 4
    assert len(calls) == 1

    calls.clear()
    res_acc = run_access_comparison(
        {
            "url": "https://staging.example.org/search?id=1",
            "other_url": "https://staging.example.org/search?id=2",
            "request_method": "POST",
            "parameter_location": "json",
            "body": '{"id":"1"}',
            "owner": {"authorization": "Bearer owner-tok-123456"},
            "other": {"authorization": "Bearer other-tok-654321"},
            "include_unauth": True,
        },
        scope,
    )
    assert res_acc["requests"] >= 2
    assert len(calls) == 1
    assert "api" in assessment_runner.get_assessment_catalog()


def test_p2_run_assessment_setup_request_secrets_mutation_scope_and_baseline_budget(monkeypatch):
    seen: list[tuple[str, str, dict, bytes]] = []
    setup_tok = "dynamic-setup-secret-xyz987"
    mode = {"ep": "search", "cap": 8}

    class SetupClient:
        def open(self, request, timeout):
            hdrs = {k.lower(): v for k, v in request.header_items()}
            seen.append((request.get_method(), request.full_url, hdrs, request.data or b""))
            path = urlsplit(request.full_url).path
            if path == "/login":
                return FakeResponse(
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps({"ep": mode["ep"], "sess": setup_tok}).encode(),
                )
            body_text = (request.data or b"").decode("utf-8", "replace")
            if "qwen-" in body_text or setup_tok in hdrs.get("authorization", ""):
                return FakeResponse(200, {"Content-Type": "text/html"}, f"<div>{body_text}</div>".encode())
            return FakeResponse(200, {"Content-Type": "text/html"}, b"<div>base</div>")

    @contextmanager
    def opener():
        yield SetupClient()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = (
        "## Разрешённые цели\n"
        "- https://staging.example.org/api/\n"
        "- https://staging.example.org/login\n"
    )

    # 1. Mutating POST with {{ep}} and {{sess}} substitutes into URL, header & body while scrubbing setup_tok
    res_ok = run_assessment(
        {
            "url": "https://staging.example.org/api/{{ep}}",
            "request_method": "POST",
            "parameter_location": "json",
            "body": '{"q":"seed","marker":"{{ep}}"}',
            "parameter": "q",
            "authorization": "Bearer {{sess}}",
            "scenarios": ["reflection"],
            "setup_request": {
                "url": "https://staging.example.org/login",
                "request_method": "POST",
                "parameter_location": "json",
                "body": '{"user":"alice"}',
                "extract": {"ep": "ep", "sess": "sess"},
            },
        },
        scope,
    )
    assert res_ok["requests"] == 3  # setup + baseline + reflection probe
    assert any(
        urlsplit(u).path == "/api/search" and hdrs.get("authorization") == f"Bearer {setup_tok}"
        for _m, u, hdrs, _b in seen
    )
    assert setup_tok not in json.dumps(res_ok)

    # 2. Post-substitution target_in_scope check blocks escaped path traversal / out-of-scope target
    seen.clear()
    mode["ep"] = "../ungranted-write"
    res_denied = run_assessment(
        {
            "url": "https://staging.example.org/api/{{ep}}",
            "request_method": "POST",
            "parameter_location": "json",
            "body": '{"q":"seed"}',
            "parameter": "q",
            "scenarios": ["reflection"],
            "setup_request": {
                "url": "https://staging.example.org/login",
                "extract": {"ep": "ep"},
            },
        },
        scope,
    )
    assert len(seen) == 1  # Only setup_request executed; post-substitution target was never hit
    assert res_denied["results"][0]["status"] == "error"
    assert "Разрешённые цели" in res_denied["results"][0]["detail"]

    # 3. setup_request exhausting MAX_HTTP_REQUESTS prevents even baseline fetch with deterministic error
    seen.clear()
    mode["ep"] = "search"
    monkeypatch.setattr(assessment_runner, "MAX_HTTP_REQUESTS", 1)
    res_cap = run_assessment(
        {
            "url": "https://staging.example.org/api/{{ep}}",
            "scenarios": ["headers", "reflection"],
            "parameter": "q",
            "setup_request": {
                "url": "https://staging.example.org/login",
                "extract": {"ep": "ep"},
            },
        },
        scope,
    )
    assert len(seen) == 1
    assert res_cap["requests"] == 1
    assert [r["status"] for r in res_cap["results"]] == ["error", "error"]
    assert "Достигнут лимит 1 запросов" in res_cap["results"][0]["detail"]


def test_p2_run_access_comparison_step_budget_and_mid_run_cancel(monkeypatch):
    import threading

    seen_calls: list[tuple[str, str, str]] = []
    cancel_ev = threading.Event()
    mode = {"cancel_on_second": False}

    class AccessBudgetClient:
        def open(self, request, timeout):
            method = request.get_method()
            path = urlsplit(request.full_url).path
            auth = request.headers.get("Authorization", "")
            seen_calls.append((method, path, auth))
            if mode["cancel_on_second"] and len(seen_calls) >= 2:
                cancel_ev.set()
            if path == "/admin/fn" and auth == "Bearer owner-tok-1" and method == "POST":
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"admin":true}')
            if path == "/admin/fn" and auth == "Bearer other-tok-2" and method == "POST":
                return FakeResponse(403, {"Content-Type": "application/json"}, b'{"error":"denied"}')
            if path == "/admin/fn" and auth == "" and method == "POST":
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"admin":true}')
            if path == "/admin/fn" and method == "GET" and auth == "Bearer other-tok-2":
                # Simulated verb-tampering bypass on GET fallback
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"admin":true}')
            if path == "/admin/fn-other":
                return FakeResponse(200, {"Content-Type": "application/json"}, b'{"other":true}')
            return FakeResponse(403, {"Content-Type": "application/json"}, b'{"error":"no"}')

    @contextmanager
    def opener():
        yield AccessBudgetClient()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = (
        "## Разрешённые цели\n- https://staging.example.org/\n"
        "## Разрешённые изменения\n- https://staging.example.org/admin/fn\n- https://staging.example.org/admin/fn-other\n"
    )
    payload = {
        "url": "https://staging.example.org/admin/fn",
        "other_url": "https://staging.example.org/admin/fn-other",
        "access_kind": "function",
        "request_method": "POST",
        "parameter_location": "json",
        "body": '{"op":"list"}',
        "include_unauth": True,
        "verb_tampering": True,
        "owner": {"authorization": "Bearer owner-tok-1"},
        "other": {"authorization": "Bearer other-tok-2"},
    }

    res_full = run_access_comparison(payload, scope)
    assert res_full["requests"] == 6
    assert [c["role"] for c in res_full["comparison"]] == [
        "owner",
        "other",
        "unauth",
        "other_own",
        "owner_on_other",
        "other_verb_alt",
    ]
    assert "owner-tok-1" not in json.dumps(res_full)
    assert "other-tok-2" not in json.dumps(res_full)
    assert len(res_full["findings"]) >= 3

    # Mid-run cancel_event stops immediately before executing remaining budget steps
    seen_calls.clear()
    cancel_ev.clear()
    mode["cancel_on_second"] = True
    res_cancelled = run_access_comparison(payload, scope, cancel_event=cancel_ev)
    assert res_cancelled["requests"] == 2
    assert res_cancelled["results"][0]["status"] == "error"
    assert "отменена" in res_cancelled["results"][0]["detail"].lower()


def test_custom_headers_reject_x_qwen_prefix_and_internal_headers():
    """custom_headers rejects all x-qwen-* headers including token/CSRF headers before network."""
    from qwen_ui_server.http_client import DISALLOWED_CUSTOM_HEADERS, validate_custom_headers

    assert "x-qwen-token" in DISALLOWED_CUSTOM_HEADERS
    assert "x-qwen-csrf" in DISALLOWED_CUSTOM_HEADERS
    assert "x-qwen-assessment-token" in DISALLOWED_CUSTOM_HEADERS

    for hdr_name in (
        "X-Qwen-Token",
        "x-qwen-csrf",
        "X-Qwen-Assessment-Token",
        "X-Qwen-Custom",
    ):
        with pytest.raises(ValueError, match="запрещён"):
            validate_custom_headers({hdr_name: "secret-val"})
        with pytest.raises(AssessmentInputError, match="запрещён"):
            run_assessment(
                {
                    "url": "https://staging.example.org/items",
                    "scenarios": ["headers"],
                    "custom_headers": {hdr_name: "secret-val"},
                },
                "## Разрешённые цели\n- https://staging.example.org/\n",
            )


def test_assessment_and_http_client_block_ui_self_port(tmp_path, monkeypatch):
    """Assessment pre-flight and pinned DNS resolution block requests to the UI loopback port."""
    import socket
    from qwen_ui_server.http_client import (
        SSRFBlockedError,
        resolve_and_validate_host,
        scoped_blocked_loopback_ports,
    )

    for target_url in (
        "http://127.0.0.1:8765/api/state",
        "http://localhost:8765/api/state",
        "http://[::1]:8765/api/state",
        "http://[::ffff:127.0.0.1]:8765/api/state",
    ):
        with pytest.raises(AssessmentInputError, match="порту UI"):
            run_assessment({"url": target_url, "scenarios": ["headers"]}, "")

    # DNS alias resolving to loopback on a custom UI port is rejected in resolve_and_validate_host
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **_kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
        ],
    )
    with scoped_blocked_loopback_ports(9876):
        with pytest.raises(SSRFBlockedError, match="порту UI"):
            resolve_and_validate_host("ui-alias.invalid", 9876)

        ctrl = AppController(base_dir=tmp_path, state_file=None)
        try:
            ctrl.port = 9876
            st, res = ctrl.run_http_assessment(
                {"url": "http://ui-alias.invalid:9876/api/state", "scenarios": ["headers"]}
            )
            assert st == 200
            assert len(res["results"]) == 1
            assert res["results"][0]["status"] == "error"
            assert "порту UI" in res["results"][0]["detail"]

            # Loopback literal targeting custom ctrl.port is blocked in pre-flight (400)
            st_lit, res_lit = ctrl.run_http_assessment(
                {"url": "http://127.0.0.1:9876/api/state", "scenarios": ["headers"]}
            )
            assert st_lit == 400
            assert "порту UI" in res_lit["error"]
        finally:
            ctrl.shutdown()


def test_p1_setup_vars_openapi_url_placeholder_and_dns_pool_cap(monkeypatch):
    """setup_vars validates openapi_url placeholders; _fetch keeps 8s chunk timeout; DNS pool is bounded."""
    import socket
    import threading
    from qwen_ui_server import http_client as hc
    from qwen_ui_server.setup_vars import validate_setup_request

    with pytest.raises(AssessmentInputError, match="missing_spec_var"):
        validate_setup_request(
            {
                "url": "https://staging.example.org/items",
                "openapi_url": "https://staging.example.org/specs/{{missing_spec_var}}/openapi.json",
                "setup_request": {
                    "url": "https://staging.example.org/auth",
                    "extract": {"tok": "token"},
                },
            },
            urlsplit("https://staging.example.org/items"),
            "",
            request_template_fn=assessment_runner.validate_request_template,
        )

    # Bounded chunk_timeout / sock_timeout honors request_deadline > 5s cleanly
    seen_timeouts: list[float] = []

    class SlowSock:
        def settimeout(self, t):
            seen_timeouts.append(t)

    class SlowResp(FakeResponse):
        def __init__(self):
            super().__init__(200, {}, b"ok")
            self.fp = SimpleNamespace(raw=SimpleNamespace(_sock=SlowSock()))

    class SlowClient:
        def open(self, _req, timeout):
            seen_timeouts.append(timeout)
            return SlowResp()

    status, _, body = assessment_runner._fetch(
        SlowClient(),
        "https://staging.example.org/items",
        request_deadline=8.0,
    )
    assert status == 200 and body == b"ok"
    assert seen_timeouts[0] > 7.5 and seen_timeouts[1] > 7.5

    # Stalled DNS calls share bounded worker pool (<= _DNS_MAX_WORKERS threads spawned)
    gate = threading.Event()
    calls = {"n": 0}

    def hanging_dns(*_a, **_kw):
        calls["n"] += 1
        gate.wait(timeout=3.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", hanging_dns)
    threads_before = threading.active_count()
    for _ in range(hc._DNS_MAX_WORKERS + 3):
        with pytest.raises(TimeoutError):
            hc.resolve_and_validate_host("slow.invalid", 80, timeout=0.06)
    gate.set()
    assert threading.active_count() - threads_before <= hc._DNS_MAX_WORKERS


def test_wave3_bola_empty_204_and_200_never_emit_medium_findings(monkeypatch):
    """204 No Content and empty 200 ('', '[]', '{}') must not produce false-positive medium BOLA/BFLA findings."""
    case = {"kind": "empty_204"}

    class _Client:
        def open(self, request, timeout):
            assert timeout == pytest.approx(10.0, abs=1e-9)
            auth = request.headers.get("Authorization", "")
            k = case["kind"]
            if k == "empty_204":
                return FakeResponse(204, {}, b"")
            if k == "empty_200_str":
                return FakeResponse(200, {"Content-Type": "text/plain"}, b"")
            if k == "empty_200_list":
                return FakeResponse(200, {"Content-Type": "application/json"}, b"[]")
            if k == "empty_200_dict":
                return FakeResponse(200, {"Content-Type": "application/json"}, b"{}")
            if k == "meaningful":
                if auth == "Bearer owner-tok" or auth == "Bearer other-tok":
                    return FakeResponse(200, {"Content-Type": "application/json"}, b'{"user":"alice","balance":100}')
                return FakeResponse(401, {"Content-Type": "application/json"}, b'{"error":"denied"}')
            return FakeResponse(403, {}, b"")

    @contextmanager
    def opener():
        yield _Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = (
        "## Разрешённые цели\n- https://staging.example.org/\n"
        "## Разрешённые изменения\n- https://staging.example.org/\n"
    )
    for empty_kind in ("empty_204", "empty_200_str", "empty_200_list", "empty_200_dict"):
        case["kind"] = empty_kind
        res = run_access_comparison(
            {
                "url": "https://staging.example.org/api/orders/1",
                "other_url": "https://staging.example.org/api/orders/2",
                "include_unauth": True,
                "owner": {"authorization": "Bearer owner-tok"},
                "other": {"authorization": "Bearer other-tok"},
            },
            scope,
        )
        assert all(f["severity"] != "medium" for f in res["findings"]), (empty_kind, res["findings"])
        assert all(f["severity"] == "info" for f in res["findings"])

    case["kind"] = "meaningful"
    res_med = run_access_comparison(
        {
            "url": "https://staging.example.org/api/orders/1",
            "include_unauth": True,
            "owner": {"authorization": "Bearer owner-tok"},
            "other": {"authorization": "Bearer other-tok"},
        },
        scope,
    )
    assert res_med["findings"][0]["severity"] == "medium"


def test_wave3_cors_get_reflection_null_origin_wildcard_creds_within_budget(monkeypatch):
    """Expanded CORS detects GET reflection, Origin: null, wildcard+creds, and keeps 8-req budget."""
    mode = {"kind": "get_reflect"}
    calls = []

    class _CorsClient:
        def open(self, request, timeout):
            calls.append(request)
            method = request.get_method()
            origin = request.headers.get("Origin", "")
            k = mode["kind"]
            if k == "get_reflect":
                if method == "OPTIONS":
                    return FakeResponse(405, {}, b"method not allowed")
                if method == "GET" and origin.startswith("https://audit-"):
                    return FakeResponse(200, {
                        "Access-Control-Allow-Origin": origin,
                        "Access-Control-Allow-Credentials": "true",
                    }, b"{}")
            elif k == "null_origin":
                if origin == "null":
                    return FakeResponse(200, {
                        "Access-Control-Allow-Origin": "null",
                        "Access-Control-Allow-Credentials": "true",
                    }, b"{}")
                return FakeResponse(200, {"Content-Type": "application/json"}, b"{}")
            elif k == "wildcard_creds":
                if method == "OPTIONS":
                    return FakeResponse(204, {
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Credentials": "true",
                    }, b"")
            elif k == "wildcard_public":
                return FakeResponse(200, {"Access-Control-Allow-Origin": "*"}, b"{}")
            return FakeResponse(200, {"Content-Type": "text/html"}, b"<html>ok</html>")

    @contextmanager
    def opener():
        yield _CorsClient()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/\n"

    # 1. GET reflection detected when OPTIONS fails
    res_get = run_assessment({"url": "https://staging.example.org/api/profile", "scenarios": ["cors"]}, scope)
    assert res_get["requests"] == 2
    assert res_get["findings"][0]["rule"] == "active.cors"
    assert res_get["findings"][0]["severity"] == "medium"

    # 2. Origin: null with credentials detected cleanly within budget
    calls.clear()
    mode["kind"] = "null_origin"
    res_null = run_assessment({"url": "https://staging.example.org/api/profile", "scenarios": ["cors"]}, scope)
    assert res_null["requests"] == 3
    assert res_null["findings"][0]["rule"] == "active.cors"
    assert "null" in res_null["findings"][0]["evidence"]

    # 3. Wildcard (*) + credentials triggers medium, while wildcard without credentials is clear
    calls.clear()
    mode["kind"] = "wildcard_creds"
    res_wc = run_assessment({"url": "https://staging.example.org/api/profile", "scenarios": ["cors"]}, scope)
    assert res_wc["findings"][0]["rule"] == "active.cors"
    assert res_wc["findings"][0]["severity"] == "medium"

    calls.clear()
    mode["kind"] = "wildcard_public"
    res_pub = run_assessment({"url": "https://staging.example.org/api/profile", "scenarios": ["cors"]}, scope)
    assert res_pub["findings"] == []

    # 4. All 8 scenarios never exceed MAX_HTTP_REQUESTS=8 even when OPTIONS returns no CORS
    calls.clear()
    mode["kind"] = "none"
    res_all = run_assessment(
        {"url": "https://staging.example.org/search?q=ok", "parameter": "q", "scenarios": list(assessment_runner.SCENARIOS)},
        scope,
    )
    assert res_all["requests"] == len(calls) == assessment_runner.MAX_HTTP_REQUESTS == 8
    assert len(res_all["results"]) == 8


def test_wave3_sql_error_signatures_and_multi_engine_template_markers(monkeypatch):
    """Expanded DB signatures and ${7*13} / <%= 7*13 %> template probes fire cleanly within 1 request."""
    mode = {"kind": "pg"}

    class _Client:
        def open(self, request, timeout):
            val = parse_qs(urlsplit(request.full_url).query, keep_blank_values=True).get("q", [""])[0]
            k = mode["kind"]
            if val == "ok":
                return FakeResponse(200, {"Content-Type": "text/html"}, b"<html>baseline</html>")
            if k == "pg" and val.endswith("'"):
                return FakeResponse(500, {}, b"ERROR: PG::SyntaxError: unterminated quoted string")
            if k == "mssql" and val.endswith("'"):
                return FakeResponse(500, {}, b"Microsoft OLE DB Provider for SQL Server: Incorrect syntax near ''")
            if k == "el" and "${7*13}" in val:
                return FakeResponse(200, {"Content-Type": "text/html"}, val.replace("${7*13}", "91").encode())
            if k == "erb" and "<%= 7*13 %>" in val:
                return FakeResponse(200, {"Content-Type": "text/html"}, val.replace("<%= 7*13 %>", "91").encode())
            return FakeResponse(200, {"Content-Type": "text/html"}, f"<html>{val}</html>".encode())

    @contextmanager
    def opener():
        yield _Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/\n"

    for db_kind in ("pg", "mssql"):
        mode["kind"] = db_kind
        res_sql = run_assessment(
            {"url": "https://staging.example.org/items?q=ok", "parameter": "q", "scenarios": ["sql_error"]},
            scope,
        )
        assert res_sql["requests"] == 2
        assert res_sql["findings"][0]["rule"] == "active.sql-error"

    for tpl_kind in ("el", "erb"):
        mode["kind"] = tpl_kind
        res_tpl = run_assessment(
            {"url": "https://staging.example.org/items?q=ok", "parameter": "q", "scenarios": ["template"]},
            scope,
        )
        assert res_tpl["requests"] == 2
        assert res_tpl["findings"][0]["rule"] == "active.template"

    mode["kind"] = "literal"
    res_lit = run_assessment(
        {"url": "https://staging.example.org/items?q=ok", "parameter": "q", "scenarios": ["template"]},
        scope,
    )
    assert res_lit["requests"] == 2 and res_lit["findings"] == []


def test_wave6_passive_security_headers_zero_budget_and_no_cookie_secret_leak(monkeypatch):
    """Passive header checks detect unsafe CSP, cookies without flags (names only), HSTS, and Referrer-Policy in 1 request."""
    mode = {"kind": "weak"}
    cookie_secret_1 = "super-secret-sid-value-abc123"
    cookie_secret_2 = "csrf-secret-value-xyz789"

    class _Client:
        def open(self, request, timeout):
            if mode["kind"] == "weak":
                resp = FakeResponse(
                    200,
                    {
                        "Content-Type": "text/html; charset=utf-8",
                        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *; style-src 'unsafe-inline'; frame-ancestors 'self'",
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "no-referrer, unsafe-url",
                        "Strict-Transport-Security": "max-age=0",
                    },
                    b"<html>ok</html>",
                )
                resp.headers.add_header(
                    "Set-Cookie", f"session_id={cookie_secret_1}; Path=/; SameSite=Lax"
                )
                resp.headers.add_header(
                    "Set-Cookie", f"prefs={cookie_secret_2}; Path=/; HttpOnly"
                )
                return resp
            if mode["kind"] == "safe_https":
                resp = FakeResponse(
                    200,
                    {
                        "Content-Type": "text/html; charset=utf-8",
                        "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; img-src * data:; frame-ancestors 'none'",
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "strict-origin-when-cross-origin",
                        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                    },
                    b"<html>safe</html>",
                )
                resp.headers.add_header(
                    "Set-Cookie",
                    f"session_id={cookie_secret_1}; Path=/; HttpOnly; Secure; SameSite=Strict",
                )
                return resp
            return FakeResponse(200, {"Content-Type": "application/json"}, b"{}")

    @contextmanager
    def opener():
        yield _Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/\n- http://127.0.0.1:8080/\n"

    res_weak = run_assessment(
        {"url": "https://staging.example.org/app", "scenarios": ["headers"]},
        scope,
    )
    assert res_weak["requests"] == 1
    assert res_weak["results"][0]["status"] == "finding"
    by_rule = {f["rule"]: f for f in res_weak["findings"]}
    assert {
        "active.csp",
        "active.referrer-policy",
        "active.hsts",
        "active.cookie-flags",
    } <= set(by_rule)
    assert "'unsafe-inline'" in by_rule["active.csp"]["evidence"]
    assert by_rule["active.hsts"]["owasp_api"] == "API8:2023"
    assert by_rule["active.hsts"]["cwe"] == "CWE-319"
    assert by_rule["active.cookie-flags"]["owasp_api"] == "API8:2023"
    assert by_rule["active.cookie-flags"]["cwe"] == "CWE-614"
    assert by_rule["active.referrer-policy"]["owasp_api"] == "API8:2023"
    assert by_rule["active.referrer-policy"]["cwe"] == "CWE-116"
    assert "session_id" in by_rule["active.cookie-flags"]["evidence"]
    assert "prefs" in by_rule["active.cookie-flags"]["evidence"]
    dumped = json.dumps(res_weak, ensure_ascii=False)
    assert cookie_secret_1 not in dumped
    assert cookie_secret_2 not in dumped

    # Safe HTTPS headers + style-src 'unsafe-inline' / img-src * produce zero findings
    mode["kind"] = "safe_https"
    res_safe = run_assessment(
        {"url": "https://staging.example.org/app", "scenarios": ["headers"]},
        scope,
    )
    assert res_safe["requests"] == 1
    assert res_safe["findings"] == []
    assert res_safe["results"][0]["status"] == "clear"

    # Loopback HTTP JSON response with nosniff emits no HSTS / Referrer-Policy false positives
    mode["kind"] = "json_only"
    res_loop = run_assessment(
        {"url": "http://127.0.0.1:8080/api", "scenarios": ["headers"]},
        scope,
    )
    assert [f["rule"] for f in res_loop["findings"]] == ["active.nosniff"]


def test_wave7_cors_prefix_and_suffix_origin_bypass_within_budget(monkeypatch):
    """CORS scenario detects evil.<host> prefix and <host>.invalid suffix allowlist regex bypasses within 8 reqs."""
    mode = {"kind": "prefix"}
    calls = []

    class _Client:
        def open(self, request, timeout):
            calls.append(request)
            origin = request.headers.get("Origin", "")
            if mode["kind"] == "prefix" and origin == "https://evil.staging.example.org":
                return FakeResponse(200, {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                }, b"{}")
            if mode["kind"] == "suffix" and origin == "https://staging.example.org.invalid":
                return FakeResponse(200, {"Access-Control-Allow-Origin": origin}, b"{}")
            return FakeResponse(200, {"Content-Type": "application/json"}, b"{}")

    @contextmanager
    def opener():
        yield _Client()

    monkeypatch.setattr(assessment_runner, "_opener", opener)
    scope = "## Разрешённые цели\n- https://staging.example.org/\n"

    res_pref = run_assessment(
        {"url": "https://staging.example.org/api/me", "scenarios": ["cors"]},
        scope,
    )
    assert res_pref["requests"] <= assessment_runner.MAX_HTTP_REQUESTS
    assert res_pref["findings"][0]["rule"] == "active.cors"
    assert res_pref["findings"][0]["severity"] == "medium"

    calls.clear()
    mode["kind"] = "suffix"
    res_suf = run_assessment(
        {"url": "https://staging.example.org/api/me", "scenarios": ["cors"]},
        scope,
    )
    assert res_suf["requests"] == 5 <= assessment_runner.MAX_HTTP_REQUESTS
    assert res_suf["findings"][0]["rule"] == "active.cors"
    assert res_suf["findings"][0]["severity"] == "low"
    assert "staging.example.org.invalid" in res_suf["findings"][0]["evidence"]


def test_wave8_http_client_validate_custom_headers_shares_qwen_common_bounds():
    """http_client.validate_custom_headers reuses qwen_common validation rules and exact Russian ValueErrors."""
    from qwen_ui_server.http_client import validate_custom_headers

    assert validate_custom_headers(None) == {}
    assert validate_custom_headers("") == {}
    assert validate_custom_headers({"X-Tenant-Id": "team-1", "Accept": "application/json"}) == {
        "x-tenant-id": "team-1",
        "accept": "application/json",
    }
    for bad, msg_re in (
        ([], "словар"),
        ({"Proxy-User": "abc"}, "запрещён"),
        ({"X-Qwen-Custom": "1"}, "запрещён"),
        ({"Authorization": "Bearer secret"}, "запрещён"),
        ({"X-Test": "café"}, "Некорректное значение"),
        ({"X-Bad\x00": "1"}, "Некорректное имя"),
        ({"X-One": "1", "x-one": "2"}, "Повторяющийся"),
        ({f"X-K{i}": "v" for i in range(17)}, "Слишком много"),
        ({"X-Big": "a" * 2049}, "Некорректное значение"),
        ({f"X-B{i}": "z" * 1800 for i in range(5)}, "Суммарный размер"),
    ):
        with pytest.raises(ValueError, match=msg_re):
            validate_custom_headers(bad)




