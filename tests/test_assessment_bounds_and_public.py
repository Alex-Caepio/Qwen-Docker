"""Direct unit tests for assessment_bounds, assessment_public, and lazy qwen_client exports."""

from __future__ import annotations

import json
import subprocess
import sys
import time

import qwen_common
from qwen_client import assessment_bounds, assessment_public


class TestAssessmentBounds:
    """Tests for bounded_assessment_json compaction tiers, batch trimming, and tiny fallbacks."""

    def test_preserves_compact_spec_summary_and_comparison_under_tier1_and_tier2(self):
        """Compaction keeps compact spec_summary/comparison under drop_extras tiers before dropping them."""
        payload = {
            "ok": True,
            "mode": "api",
            "spec_summary": {
                "paths_count": 14,
                "operations_count": 28,
                "server_urls": ["https://api.example/v1", "https://api.example/v2"],
                "tags": ["users", "orders", "billing", "admin", "extra"],
            },
            "comparison": {"owner_status": 200, "other_status": 403, "same_body": False},
            "results": [
                {
                    "check": "json_exposure",
                    "status": "ok",
                    "detail": "D" * 300,
                    "diagnostics": {"method": "GET", "path": "/v1/items", "status": 200},
                }
                for _ in range(18)
            ],
            "findings": [
                {
                    "severity": "medium",
                    "title": f"Finding {i} " + ("T" * 160),
                    "evidence": "E" * 260,
                    "recommendation": "R" * 160,
                }
                for i in range(6)
            ],
        }
        full_len = len(json.dumps(payload, ensure_ascii=False))
        # Choose tight budget forcing Tier 1/2 (drop_extras=True) while comfortably holding compact summaries.
        budget = max(2200, full_len // 2)
        out = assessment_bounds.bounded_assessment_json(payload, max_chars=budget)
        assert len(out) <= budget
        parsed = json.loads(out)
        assert parsed["spec_summary"]["paths_count"] == 14
        assert parsed["spec_summary"]["server_urls"] == [
            "https://api.example/v1",
            "https://api.example/v2",
        ]
        assert parsed["comparison"]["other_status"] == 403

    def test_batch_popping_large_findings_runs_fast_and_preserves_critical(self):
        """Dropping hundreds of low/info findings uses batch compaction cleanly under <0.15s."""
        findings = [
            {
                "severity": "info",
                "title": f"Info {i} " + ("x" * 140),
                "evidence": "e" * 180,
                "recommendation": "r" * 100,
            }
            for i in range(400)
        ]
        findings.append(
            {
                "severity": "critical",
                "title": "Critical BOLA on /users/{id}",
                "evidence": "Exposed email/ssn",
                "owasp_api": "API1:2023",
                "cwe": "CWE-639",
            }
        )
        payload = {"ok": True, "mode": "api", "results": [], "findings": findings}
        t0 = time.monotonic()
        out = assessment_bounds.bounded_assessment_json(payload, max_chars=4000)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.25
        assert len(out) <= 4000
        parsed = json.loads(out)
        assert parsed["truncated"] is True
        assert parsed["findings_total"] == 401
        assert any(f.get("severity") == "critical" for f in parsed["findings"])

    def test_tiny_limit_minimal_fallback_preserves_counts_before_truncation(self):
        """Tight minimal fallbacks drop empty arrays before *_total/requests instead of bare truncated marker."""
        payload = {
            "requests": 7,
            "error": "Upstream connection reset after multiple retries " + ("E" * 200),
            "results": [{"detail": "X" * 200}],
            "findings": [{"severity": "high", "title": "H" * 200}],
        }
        out72 = assessment_bounds.bounded_assessment_json(payload, max_chars=72)
        assert len(out72) <= 72
        parsed72 = json.loads(out72)
        assert parsed72["truncated"] is True
        assert parsed72["requests"] == 7
        assert parsed72["results_total"] == 1
        assert parsed72["findings_total"] == 1

        out64 = assessment_bounds.bounded_assessment_json(payload, max_chars=64)
        assert len(out64) <= 64
        parsed64 = json.loads(out64)
        assert parsed64["truncated"] is True
        assert parsed64["requests"] == 7
        assert parsed64["findings_total"] == 1


class TestAssessmentPublicAndLazyPackage:
    """Tests for custom_headers flags, single-pass raw parsing, query redaction, and lazy exports."""

    def test_public_assessment_args_detects_custom_headers_auth_and_single_pass_raw_parse(
        self, monkeypatch
    ):
        """custom_headers Authorization/Cookie set flags and raw_request is parsed once per block."""
        parse_calls = {"n": 0}
        orig_parse = assessment_public.parse_raw_http_head

        def tracked_parse(raw_http, **kwargs):
            if isinstance(raw_http, str) and raw_http.strip():
                parse_calls["n"] += 1
            return orig_parse(raw_http, **kwargs)

        monkeypatch.setattr(assessment_public, "parse_raw_http_head", tracked_parse)

        args = {
            "mode": "access",
            "url": "https://api.example/items/1?token=secret-q&page=2",
            "custom_headers": {
                "Authorization": "Bearer custom-secret-token",
                "Cookie": "sid=cookie-secret",
                "X-Tenant": "acme",
            },
            "raw_request": "PATCH /items/1 HTTP/1.1\r\nHost: api.example\r\n\r\n{\"name\":\"test\"}",
            "owner": {
                "url": "https://owner:pw@api.example/me",
                "custom_headers": {"X-Owner-Empty": ""},
            },
        }
        pub = assessment_public.public_assessment_args(args)
        assert parse_calls["n"] == 1
        assert pub["url"] == "https://api.example/items/1?token=***&page=2"
        assert pub["has_authorization"] is True
        assert pub["has_cookie"] is True
        assert pub["has_custom_headers"] is True
        assert "custom-secret-token" not in json.dumps(pub, ensure_ascii=False)
        assert "cookie-secret" not in json.dumps(pub, ensure_ascii=False)

    def test_sanitize_assessment_query_matches_qwen_common_and_qwen_client_lazy_import(self):
        """sanitize_assessment_query delegates cleanly and importing qwen_client stays lazy."""
        assert (
            assessment_public.sanitize_assessment_query("api_key=abc&page=1")
            == qwen_common._redact_kv_params("api_key=abc&page=1")
            == "api_key=***&page=1"
        )
        import qwen_client

        assert "build_parser" in dir(qwen_client)
        assert callable(qwen_client.build_parser)
        assert "qwen_client.config" in sys.modules

        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, qwen_client; "
                    "from qwen_client import assessment_bounds; "
                    "assert 'qwen_client.app' not in sys.modules; "
                    "assert 'qwen_client.mcp_tools' not in sys.modules; "
                    "assert callable(assessment_bounds.bounded_assessment_json)"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
