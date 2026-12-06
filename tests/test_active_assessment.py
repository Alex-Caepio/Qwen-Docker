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


def test_caido_copy_replays_scoped_post_without_untrusted_headers(monkeypatch):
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
                resp = FakeResponse(200, {"X-Content-Type-Options": "nosniff"}, b"ok")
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


def test_path_null_byte_and_mutation_grants_enforced(fake_http):
    assert assessment_runner._safe_path("/app/%00") is False
    assert assessment_runner._safe_path("/app/%2500/admin") is False
    assert assessment_runner._safe_path("/app/file%00.txt") is False

    scope = "## Разрешённые цели\n- https://staging.example.org/search\n"
    with pytest.raises(AssessmentInputError):
        run_assessment({"url": "https://staging.example.org/search/%00", "scenarios": ["headers"]}, scope)
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_assessment({
            "url": "https://staging.example.org/search",
            "request_method": "POST",
            "parameter_location": "form",
            "body": "q=1",
            "parameter": "q",
            "scenarios": ["reflection"],
        }, scope)
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_access_comparison({
            "url": "https://staging.example.org/search",
            "request_method": "POST",
            "parameter_location": "json",
            "body": '{"id":1}',
            "owner": {"authorization": "Bearer a"},
            "other": {"authorization": "Bearer b"},
        }, scope)
    assert fake_http == []

    english_scope = (
        "## allowed targets\n- https://staging.example.org/search\n"
        "## allowed mutations\n- https://staging.example.org/search?tenant=acme\n"
    )
    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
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
    "127.0.0.1",
    "169.254.169.254",
    "10.0.0.5",
    "172.16.0.1",
    "192.168.1.10",
    "::1",
    "fe80::1",
    "fc00::1",
    "0.0.0.0",
    "224.0.0.1",
    "240.0.0.1",
    "::ffff:127.0.0.1",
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
        "## Разрешённые цели\n- http://app.example.com/\n",
    )
    assert [item["status"] for item in res["results"]] == ["error", "error"]
    assert "SSRF" in res["results"][0]["detail"] or "заблокирован" in res["results"][0]["detail"] or "не разрешён" in res["results"][0]["detail"]
    assert res["results"][0]["detail"] == res["results"][1]["detail"]
    assert res["findings"] == []
    assert connect_calls == []


def test_ssrf_literal_blocking_dns_pinning_and_scope_opt_ins(monkeypatch):
    import socket
    from qwen_ui_server import http_client

    # Disallowed metadata/obfuscated/unspecified/multicast literals fail closed before network
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://0x7f000001/admin",
        "http://0.0.0.0/status",
        "http://224.0.0.1/status",
    ):
        scope_for_bad = f"## Разрешённые цели\n- {bad_url}\n"
        with pytest.raises(AssessmentInputError):
            run_assessment({"url": bad_url, "scenarios": ["headers"]}, scope_for_bad)

    # Explicit private IP literal in SCOPE.md target entry is permitted, while hostname -> 10.0.0.5 without opt-in is blocked
    connected_addrs = []

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            self.buf = io.BytesIO(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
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

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 80))])
    monkeypatch.setattr(socket, "socket", FakeSocket)
    res_priv_literal = run_assessment(
        {"url": "http://10.0.0.5/internal", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://10.0.0.5/internal\n",
    )
    assert res_priv_literal["results"][0]["status"] == "clear"
    assert connected_addrs == [("10.0.0.5", 80)]

    # DNS rebinding across requests: 1st request connects to pinned 93.184.216.34, 2nd rebinds to 127.0.0.1 and blocks
    connected_addrs.clear()
    dns_calls = []
    dns_answers = [
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))],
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

    # Empty opt-in section still blocks private IP behind hostname, while explicit opt-in allows RFC1918/loopback
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 80))])
    res_empty_optin = run_assessment(
        {"url": "http://internal.example.local/api", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://internal.example.local/api\n## Разрешённые локальные адреса\n# comment\n",
    )
    assert res_empty_optin["results"][0]["status"] == "error"

    connected_addrs.clear()
    res_with_optin = run_assessment(
        {"url": "http://internal.example.local/api", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://internal.example.local/api\n## allow private ips\n- 10.0.0.0/8\n",
    )
    assert connected_addrs == [("10.1.2.3", 80)]
    assert res_with_optin["results"][0]["status"] == "clear"

    # Explicit opt-in for hostname still blocks metadata link-local 169.254.169.254
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))])
    res_meta = run_assessment(
        {"url": "http://internal.example.local/api", "scenarios": ["headers"]},
        "## Разрешённые цели\n- http://internal.example.local/api\n## allow private ips\n- internal.example.local\n",
    )
    assert res_meta["results"][0]["status"] == "error"
    assert isinstance(http_client.SSRFBlockedError("x"), ValueError)


def test_real_threading_http_server_loopback_and_localhost_pass():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        ip_url = f"http://127.0.0.1:{port}/empty"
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
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_put_patch_delete_require_mutation_grant_and_work_with_body_or_query(monkeypatch, method):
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
    full_scope = target_only_scope + f"## Разрешённые изменения\n- {url}\n"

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

    with pytest.raises(AssessmentInputError, match="Разрешённые изменения"):
        run_assessment(payload, target_only_scope)
    assert calls == []

    with pytest.raises(AssessmentInputError, match="GET"):
        run_assessment({**payload, "scenarios": ["headers"]}, full_scope)
    assert calls == []

    res = run_assessment(payload, full_scope)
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
    assert res["requests"] == len(calls) == 3
    get_hdrs = {k.lower(): v for k, v in calls[0].header_items()}
    assert get_hdrs["x-tenant-id"] == "tenant-a"
    assert get_hdrs["x-api-key"] == "secret-api-key"
    assert get_hdrs["x-auth-token"] == "tok-123"
    assert get_hdrs["accept"] == "application/json"
    assert "x-untrusted" not in get_hdrs
    for non_get in calls[1:]:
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

