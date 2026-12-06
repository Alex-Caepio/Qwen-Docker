"""Unit tests for caido-check.py diagnostics, JSON safety, and exit codes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import pytest

from tests.conftest import REPO_ROOT, load_module_from_path


@pytest.fixture
def caido_check():
    """Load caido-check.py as a Python module."""
    return load_module_from_path("caido_check_mod", REPO_ROOT / "caido-check.py")


def _write_token(home: Path, payload) -> None:
    token_dir = home / ".caido-mcp"
    token_dir.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, str):
        (token_dir / "token.json").write_text(payload, encoding="utf-8")
    else:
        (token_dir / "token.json").write_text(json.dumps(payload), encoding="utf-8")


class TestCaidoCheck:
    """Tests for caido-check.py error handling, single client reuse, and exit codes."""

    def test_invalid_url_returns_2(self, caido_check, tmp_path):
        """Non-http/invalid CAIDO_URL returns exit code 2."""
        assert caido_check.diagnose(tmp_path, "file:///etc/passwd") == 2
        assert caido_check.diagnose(tmp_path, "http://user:pass@127.0.0.1:8080") == 2

    def test_missing_or_malformed_token_returns_1(self, caido_check, tmp_path, capsys):
        """Missing, non-dict, or invalid token.json returns exit code 1 without crashing."""
        assert caido_check.diagnose(tmp_path, "http://127.0.0.1:8080") == 1
        _write_token(tmp_path, ["not-a-dict"])
        assert caido_check.diagnose(tmp_path, "http://127.0.0.1:8080") == 1
        _write_token(tmp_path, "{bad json")
        assert caido_check.diagnose(tmp_path, "http://127.0.0.1:8080") == 1
        _write_token(tmp_path, {"accessToken": ""})
        assert caido_check.diagnose(tmp_path, "http://127.0.0.1:8080") == 1
        out = capsys.readouterr().out
        assert "Токен недоступен" in out

    def test_single_client_reused_and_success_returns_0(self, caido_check, tmp_path, monkeypatch, capsys):
        """All 3 GraphQL queries reuse a single httpx.Client and return 0 when healthy."""
        _write_token(tmp_path, {"accessToken": "tok-12345"})
        client_inits = 0
        seen_urls = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            assert request.headers.get("Authorization") == "Bearer tok-12345"
            body = json.loads(request.content.decode("utf-8"))
            if "currentProject" in body["query"]:
                return httpx.Response(200, json={"data": {"currentProject": {"project": {"__typename": "Project"}}}})
            return httpx.Response(200, json={"data": {"requests": {"pageInfo": {"hasNextPage": False}}}})

        real_client_cls = httpx.Client

        class CountingClient(real_client_cls):
            def __init__(self, *args, **kwargs):
                nonlocal client_inits
                client_inits += 1
                kwargs["transport"] = httpx.MockTransport(handler)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(caido_check.httpx, "Client", CountingClient)
        rc = caido_check.diagnose(tmp_path, "http://127.0.0.1:9080/")
        assert rc == 0
        assert client_inits == 1
        assert seen_urls == ["http://127.0.0.1:9080/graphql"] * 3
        out = capsys.readouterr().out
        assert "Проект OK" in out
        assert "История OK" in out
        assert "Фильтр OK" in out

    @pytest.mark.parametrize(
        "responses",
        [
            [httpx.Response(502, text="Bad Gateway")] * 3,
            [httpx.Response(200, json={"errors": [{"extensions": None}], "data": None})] * 3,
            [httpx.Response(200, json={"data": None})] * 3,
            [httpx.Response(200, text="not-json")] * 3,
            [httpx.Response(200, json={"data": {"currentProject": None}})] * 3,
        ],
    )
    def test_null_fields_and_http_errors_return_nonzero(
        self, caido_check, tmp_path, monkeypatch, responses
    ):
        """HTTP errors, invalid JSON, null extensions/data, and missing project return 1 without AttributeError."""
        _write_token(tmp_path, {"accessToken": "tok-12345"})
        resp_iter = iter(responses)

        real_client_cls = httpx.Client

        class MockedClient(real_client_cls):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(lambda req: next(resp_iter))
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(caido_check.httpx, "Client", MockedClient)
        rc = caido_check.diagnose(tmp_path, "http://127.0.0.1:8080")
        assert rc == 1

    def test_main_cli_flags_and_exception_redacts_secret(
        self, caido_check, tmp_path, monkeypatch, capsys
    ):
        """CLI flags --home/--url work and network errors never print the token."""
        secret = "caido-super-secret-token"
        _write_token(tmp_path, {"accessToken": secret})

        real_client_cls = httpx.Client

        class FailingClient(real_client_cls):
            def __init__(self, *args, **kwargs):
                def _raise(req):
                    raise httpx.ConnectError(f"failed with {secret}", request=req)

                kwargs["transport"] = httpx.MockTransport(_raise)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr(caido_check.httpx, "Client", FailingClient)
        rc = caido_check.main(["--home", str(tmp_path), "--url", "http://127.0.0.1:8080"])
        assert rc == 1
        captured = capsys.readouterr()
        assert secret not in captured.out
        assert secret not in captured.err
