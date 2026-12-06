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
    }, "## Разрешённые цели\n- https://staging.example.org/search\n")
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
                            f"## Разрешённые цели\n- {url}\n")
    assert result["requests"] == 2
    assert all(call.headers["Authorization"] == "Bearer copied" for call in calls)
    assert all(call.headers["X-csrf-token"] == "csrf-secret" for call in calls)
    assert all("X-untrusted" not in call.headers for call in calls)
    assert all(b"safe=yes" in call.data for call in calls)
    assert "copied" not in json.dumps(result)
    assert "csrf-secret" not in json.dumps(result)


def test_invalid_post_or_copied_host_fails_before_network(fake_http):
    url = "https://staging.example.org/search"
    scope = f"## Разрешённые цели\n- {url}\n"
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
                   "## Разрешённые цели\n- https://staging.example.org/search\n")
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
        f"## Разрешённые цели\n- {url}\n",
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
    scope = "## Разрешённые цели\n- https://staging.example.org/api/v1?tenant=acme\n"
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