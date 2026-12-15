"""Unit tests for the shared zero-dependency qwen_common module."""

from __future__ import annotations

import time

import pytest

import qwen_common


class TestProviderResolution:
    """Provider, model, base_url, and API key isolation tests."""

    def test_provider_urls_isolated_no_cross_fallback(self):
        """openai and aimlapi never fall back to each other's URLs or defaults."""
        env = {
            "AIMLAPI_BASE_URL": "https://aiml.custom/v1",
            "OPENAI_BASE_URL": "https://openai.custom/v1",
        }
        assert qwen_common.resolve_base_url("aimlapi", env=env) == "https://aiml.custom/v1"
        assert qwen_common.resolve_base_url("openai", env=env) == "https://openai.custom/v1"

        # Without env vars, openai must default to DEFAULT_OPENAI_URL, not AIMLAPI
        assert qwen_common.resolve_base_url("openai", env={}) == qwen_common.DEFAULT_OPENAI_URL
        assert qwen_common.resolve_base_url("aimlapi", env={}) == qwen_common.DEFAULT_AIMLAPI_URL
        assert qwen_common.DEFAULT_OPENAI_URL != qwen_common.DEFAULT_AIMLAPI_URL

        # Only AIMLAPI_BASE_URL set must not affect openai
        assert (
            qwen_common.resolve_base_url("openai", env={"AIMLAPI_BASE_URL": "https://aiml.only/v1"})
            == qwen_common.DEFAULT_OPENAI_URL
        )

        # Ollama symbols removed from qwen_common
        for removed in (
            "MODEL",
            "MODEL_NAME",
            "DEFAULT_OLLAMA_URL",
            "DEFAULT_OLLAMA_NUM_CTX",
            "DEFAULT_OLLAMA_NUM_PREDICT",
            "default_ollama_history_limit",
        ):
            assert not hasattr(qwen_common, removed)

    def test_api_keys_isolated_no_cross_fallback(self):
        """API keys never cross-fallback between openai and aimlapi."""
        env_aiml_only = {"AIMLAPI_API_KEY": "sk-aiml-secret"}
        assert qwen_common.resolve_api_key("aimlapi", env=env_aiml_only) == ("sk-aiml-secret", "env")
        assert qwen_common.resolve_api_key("openai", env=env_aiml_only) == ("", "none")

        env_openai_only = {"OPENAI_API_KEY": "sk-openai-secret"}
        assert qwen_common.resolve_api_key("openai", env=env_openai_only) == ("sk-openai-secret", "env")
        assert qwen_common.resolve_api_key("aimlapi", env=env_openai_only) == ("", "none")

        # Session override wins over env for cloud providers
        assert (
            qwen_common.resolve_api_key("openai", session_override="sk-session", env=env_openai_only)
            == ("sk-session", "session")
        )
        assert qwen_common.provider_env_key_name("aimlapi") == "AIMLAPI_API_KEY"
        assert qwen_common.provider_env_key_name("openai") == "OPENAI_API_KEY"

    def test_model_defaults_per_provider(self):
        """Each provider has its own default model and respects explicit/LLM_MODEL."""
        assert qwen_common.resolve_model("aimlapi", env={}) == qwen_common.DEFAULT_AIMLAPI_MODEL
        assert qwen_common.resolve_model("openai", env={}) == qwen_common.DEFAULT_OPENAI_MODEL
        assert qwen_common.resolve_model("openai", explicit_model="gpt-4.1", env={"LLM_MODEL": "x"}) == "gpt-4.1"
        assert qwen_common.resolve_model("openai", env={"LLM_MODEL": "gpt-4o"}) == "gpt-4o"

    def test_parse_provider_validation(self):
        """parse_provider defaults to aimlapi and rejects ollama and unknown providers with ValueError."""
        assert qwen_common.VALID_PROVIDERS == ("aimlapi", "openai")
        assert qwen_common.normalize_provider(None) == "aimlapi"
        assert qwen_common.normalize_provider("ollama") == "aimlapi"
        assert qwen_common.normalize_provider("OpenAI") == "openai"

        assert qwen_common.parse_provider(None, env={}) == "aimlapi"
        assert qwen_common.parse_provider("OpenAI", env={}) == "openai"
        assert qwen_common.parse_provider(None, env={"LLM_PROVIDER": "AIMLAPI"}) == "aimlapi"
        with pytest.raises(ValueError):
            qwen_common.parse_provider("ollama", env={})
        with pytest.raises(ValueError):
            qwen_common.parse_provider(None, env={"LLM_PROVIDER": "ollama"})
        with pytest.raises(ValueError):
            qwen_common.parse_provider("anthropic", env={})

    def test_history_limit_and_max_tool_steps_defaults_and_env(self):
        """HISTORY_LIMIT and MAX_TOOL_STEPS use cloud defaults and LLM_HISTORY_LIMIT is honored."""
        assert qwen_common.HISTORY_LIMIT == qwen_common.DEFAULT_CLOUD_HISTORY_LIMIT == 768000
        assert qwen_common.MAX_TOOL_STEPS == qwen_common.DEFAULT_CLOUD_MAX_TOOL_STEPS == 300
        assert qwen_common.DEFAULT_CLOUD_MAX_TOKENS == 16384
        assert (
            qwen_common.history_limit_for_provider("aimlapi", env={})
            == qwen_common.DEFAULT_CLOUD_HISTORY_LIMIT
        )
        assert (
            qwen_common.history_limit_for_provider("openai", env={})
            == qwen_common.DEFAULT_CLOUD_HISTORY_LIMIT
        )
        assert qwen_common.history_limit_for_provider("aimlapi", env={"LLM_HISTORY_LIMIT": "9000"}) == 9000
        assert (
            qwen_common.history_limit_for_provider("openai", env={"LLM_HISTORY_LIMIT": "bad"}, strict=False)
            == qwen_common.DEFAULT_CLOUD_HISTORY_LIMIT
        )
        with pytest.raises(ValueError):
            qwen_common.history_limit_for_provider("openai", env={"LLM_HISTORY_LIMIT": "0"}, strict=True)

    def test_resolve_llm_config_full(self):
        """resolve_llm_config validates positive int env vars and combines fields without ollama params."""
        default_cfg = qwen_common.resolve_llm_config(env={})
        assert default_cfg["provider"] == "aimlapi"
        assert default_cfg["model"] == qwen_common.DEFAULT_AIMLAPI_MODEL
        assert default_cfg["base_url"] == qwen_common.DEFAULT_AIMLAPI_URL
        assert default_cfg["api_key"] == ""
        assert default_cfg["api_key_source"] == "none"
        assert default_cfg["history_limit"] == 768000
        assert default_cfg["token_limit"] is None
        assert default_cfg["max_steps"] == 300
        assert default_cfg["max_tokens"] == 16384
        assert "num_ctx" not in default_cfg
        assert "num_predict" not in default_cfg

        cfg = qwen_common.resolve_llm_config(
            provider="openai",
            env={
                "OPENAI_API_KEY": "sk-123456",
                "LLM_MAX_STEPS": "25",
                "LLM_MAX_TOKENS": "4096",
                "LLM_TOKEN_LIMIT": "16384",
            },
        )
        assert cfg["provider"] == "openai"
        assert cfg["model"] == qwen_common.DEFAULT_OPENAI_MODEL
        assert cfg["base_url"] == qwen_common.DEFAULT_OPENAI_URL
        assert cfg["api_key"] == "sk-123456"
        assert cfg["api_key_source"] == "env"
        assert cfg["max_steps"] == 25
        assert cfg["max_tokens"] == 4096
        assert cfg["token_limit"] == 16384
        assert "num_ctx" not in cfg
        assert "num_predict" not in cfg

        assert qwen_common.parse_optional_positive_int_env("LLM_TOKEN_LIMIT", env={"LLM_TOKEN_LIMIT": "  "}) is None

        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="ollama", env={})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="aimlapi", env={"LLM_MAX_TOKENS": "0"})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="openai", env={"LLM_MAX_STEPS": "abc"})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="openai", env={"LLM_TOKEN_LIMIT": "0"})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="openai", env={"LLM_TOKEN_LIMIT": "bad"})


class TestUrlAndRedaction:
    """URL validation, endpoint joining, and secret redaction tests."""

    def test_validate_base_url(self):
        """Rejects empty hostname, userinfo, non-http schemes, whitespace, and control chars."""
        assert qwen_common.validate_base_url("http://127.0.0.1:11434")
        assert qwen_common.validate_base_url("https://api.openai.com/v1")
        assert not qwen_common.validate_base_url("")
        assert not qwen_common.validate_base_url("http://:8080")
        assert not qwen_common.validate_base_url("file:///etc/passwd")
        assert not qwen_common.validate_base_url("ftp://example.com")
        assert not qwen_common.validate_base_url("https://user:pass@example.com/v1")
        assert qwen_common.validate_base_url("https://user:pass@example.com/v1", allow_userinfo=True)
        assert not qwen_common.validate_base_url("https://example.com/v1\nX-Inject: 1")
        assert not qwen_common.validate_base_url("https://example.com/v1 bad")

    def test_openai_endpoints_handle_versioned_paths(self):
        """openai_chat_url and openai_models_url do not double-append /v1 on /v1beta/openai."""
        assert qwen_common.openai_chat_url("https://api.openai.com") == "https://api.openai.com/v1/chat/completions"
        assert qwen_common.openai_chat_url("https://api.openai.com/v1") == "https://api.openai.com/v1/chat/completions"
        assert (
            qwen_common.openai_chat_url("https://generativelanguage.googleapis.com/v1beta/openai")
            == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        )
        assert (
            qwen_common.openai_models_url("https://generativelanguage.googleapis.com/v1beta/openai/")
            == "https://generativelanguage.googleapis.com/v1beta/openai/models"
        )
        assert (
            qwen_common.openai_models_url("https://custom.host/proxy")
            == "https://custom.host/proxy/v1/models"
        )

    def test_redact_url_credentials_and_secret(self):
        """Redacts Bearer tokens (case-insensitive), URL userinfo, query keys, and raw keys."""
        raw = "Failed calling https://alice:s3cr3t@api.example.com/v1?api_key=abc123&ok=1 with bearer TopSecretToken"
        redacted = qwen_common.redact_secret(raw, "TopSecretToken", extra_secrets=["my-extra-key"])
        assert "alice" not in redacted
        assert "s3cr3t" not in redacted
        assert "abc123" not in redacted
        assert "TopSecretToken" not in redacted
        assert "ok=1" in redacted
        assert "bearer ***" in redacted.lower()

        headers = qwen_common.sanitize_headers(
            {
                "Authorization": "Bearer sk-live-secret",
                "X-Api-Key": "secret-2",
                "Content-Type": "application/json",
            }
        )
        assert headers["Authorization"] == "Bearer ***"
        assert headers["X-Api-Key"] == "***"
        assert headers["Content-Type"] == "application/json"

    def test_is_loopback_host_and_should_send_api_key(self):
        """API keys are allowed over HTTPS or loopback HTTP, never remote plain HTTP."""
        assert qwen_common.is_loopback_host("localhost")
        assert qwen_common.is_loopback_host("LOCALHOST.")
        assert qwen_common.is_loopback_host("127.0.0.1")
        assert qwen_common.is_loopback_host("::1")
        assert not qwen_common.is_loopback_host("10.0.0.1")
        assert not qwen_common.is_loopback_host("example.com")
        assert not qwen_common.is_loopback_host("")
        assert not qwen_common.is_loopback_host(None)

        assert qwen_common.should_send_api_key("https://api.openai.com/v1")
        assert qwen_common.should_send_api_key("http://127.0.0.1:8000/v1")
        assert qwen_common.should_send_api_key("http://localhost:8000/v1")
        assert qwen_common.should_send_api_key("http://[::1]:8000/v1")
        assert not qwen_common.should_send_api_key("http://10.0.0.5:8000/v1")
        assert not qwen_common.should_send_api_key("http://api.openai.com/v1")
        assert not qwen_common.should_send_api_key("https://user:pass@api.openai.com/v1")
        assert not qwen_common.should_send_api_key("file:///etc/passwd")

    def test_resolve_llm_config_rejects_invalid_base_url(self):
        """resolve_llm_config rejects non-HTTP or userinfo-bearing base URLs."""
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="aimlapi", env={"AIMLAPI_BASE_URL": "file:///etc/passwd"})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(
                provider="openai",
                env={"OPENAI_BASE_URL": "https://user:pass@api.openai.com/v1"},
            )

    def test_redact_secret_and_headers_cover_basic_token_cookies_and_non_http_urls(self):
        """Redaction scrubs Basic/Token auth, Cookie/Set-Cookie/X-Auth-Token, extra query params, and non-HTTP URLs."""
        headers = qwen_common.sanitize_headers(
            {
                "Authorization": "Basic dXNlcjpwYXNz",
                "Proxy-Authorization": "Token tok-999",
                "X-Auth-Token": "xauth-secret",
                "X-API-Key": "xapi-secret",
                "Cookie": "sid=abc; csrf=123",
                "Set-Cookie": "sid=abc; Path=/; HttpOnly",
                "Accept": "application/json",
            }
        )
        assert headers["Authorization"] == "Basic ***"
        assert headers["Proxy-Authorization"] == "Token ***"
        assert headers["X-Auth-Token"] == "***"
        assert headers["X-API-Key"] == "***"
        assert headers["Cookie"] == "***"
        assert headers["Set-Cookie"] == "***"
        assert headers["Accept"] == "application/json"

        raw = (
            "Authorization: Basic dXNlcjpwYXNz\n"
            "{'Proxy-Authorization': 'Token tok-999', 'X-Auth-Token': 'xauth-secret'}\n"
            "X-API-Key: xapi-secret\n"
            "Cookie: sid=abc; csrf=123\n"
            "Set-Cookie: sid=xyz; Path=/; HttpOnly\n"
            "https://ex.com/a?x-api-key=k1&jwt=j2&refresh_token=r3&ok=1\n"
            "socks5://bob:pw999@proxy.internal:1080/foo\n"
            "Basic auth check failed with invalid token"
        )
        redacted = qwen_common.redact_secret(raw)
        for leaked in ("dXNlcjpwYXNz", "tok-999", "xauth-secret", "xapi-secret", "sid=abc", "sid=xyz", "k1", "j2", "r3", "bob", "pw999"):
            assert leaked not in redacted
        assert "Authorization: Basic ***" in redacted
        assert "'Proxy-Authorization': 'Token ***'" in redacted
        assert "Cookie: ***" in redacted
        assert "Set-Cookie: ***" in redacted
        assert "ok=1" in redacted
        assert "socks5://***@proxy.internal:1080/foo" in redacted
        assert "Basic auth check failed with invalid token" in redacted

    def test_decode_utf8_bounded(self):
        """decode_utf8_bounded trims broken multi-byte UTF-8 tails when truncated."""
        raw = "Привет".encode("utf-8")
        assert qwen_common.decode_utf8_bounded(raw[:-1], truncated=True) == "Приве"
        assert qwen_common.decode_utf8_bounded(raw, truncated=False) == "Привет"

    def test_redaction_covers_non_bearer_auth_json_secrets_and_url_fragments(self):
        """Redacts ApiKey/Digest/AWS4 auth headers, extended headers, JSON keys, URL fragments, and malformed URLs."""
        headers = qwen_common.sanitize_headers(
            {
                "Authorization": "ApiKey my-custom-api-key",
                "X-Api-Token": "tok-xapi",
                "X-Access-Token": "tok-xacc",
                "X-CSRF-Token": "tok-csrf",
                "Private-Token": "tok-priv",
                "X-Auth-Token": "tok-xauth",
            }
        )
        assert headers["Authorization"] == "***"
        assert headers["X-Api-Token"] == "***"
        assert headers["X-Access-Token"] == "***"
        assert headers["X-CSRF-Token"] == "***"
        assert headers["Private-Token"] == "***"
        assert headers["X-Auth-Token"] == "***"

        raw = (
            "Authorization: ApiKey custom-secret-111\n"
            'Authorization: Digest username="admin", realm="app", response="deadbeef999"\n'
            '{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIA123/s3, Signature=sig999"}\n'
            '{"accessToken": "tok-acc-1", "refreshToken": "tok-ref-2", "client_secret": "cs-3"}\n'
            "X-Api-Token: hdr-tok-4\n"
            "https://app.example/cb#access_token=frag-jwt-5&state=ok\n"
            "https://alice:pw777@[bad?api_key=q8#token=f9\n"
            '{"url": "https://bob:pw888@host.test/p?token=q10"}\n'
            "see https://host.test/x?key=q11, done"
        )
        redacted = qwen_common.redact_secret(raw)
        for leaked in (
            "custom-secret-111",
            "deadbeef999",
            "AKIA123",
            "sig999",
            "tok-acc-1",
            "tok-ref-2",
            "cs-3",
            "hdr-tok-4",
            "frag-jwt-5",
            "alice",
            "pw777",
            "q8",
            "f9",
            "bob",
            "pw888",
            "q10",
            "q11",
        ):
            assert leaked not in redacted
        assert "state=ok" in redacted
        assert ", done" in redacted
        assert '"}' in redacted


class TestSharedSecurityPrimitives:
    def test_sensitive_key_and_header_classifiers(self):
        """Identifies secret query parameters and HTTP headers while ignoring benign ones."""
        assert qwen_common.is_sensitive_query_key("access_token") is True
        assert qwen_common.is_sensitive_query_key("user%5FapiKey") is True
        assert qwen_common.is_sensitive_query_key("page") is False
        assert qwen_common.is_sensitive_header_name("Authorization") is True
        assert qwen_common.is_sensitive_header_name("X-Session-Token") is True
        assert qwen_common.is_sensitive_header_name("Accept") is False

    def test_ip_literal_classification_and_metadata_checks(self):
        """Classifies canonical, IPv4-mapped, obfuscated, and cloud metadata addresses."""
        ip_obj, canonical = qwen_common.parse_ip_literal("[::ffff:127.0.0.1%eth0]")
        assert canonical is True and str(ip_obj) == "::ffff:127.0.0.1"
        obf_obj, obf_canonical = qwen_common.parse_ip_literal("0x7f000001")
        assert obf_canonical is False and str(obf_obj) == "127.0.0.1"

        cands, is_lit = qwen_common.parse_ip_candidates("[::ffff:10.0.0.1]")
        assert is_lit is True and "10.0.0.1" in cands

        assert qwen_common.classify_ip_address("169.254.169.254")[0] == "link_local"
        assert qwen_common.classify_ip_address("10.0.0.5")[0] == "private"
        assert qwen_common.classify_ip_address("127.0.0.1")[0] == "loopback"
        assert qwen_common.classify_ip_address("198.18.0.1")[0] == "reserved"
        assert qwen_common.classify_ip_address("8.8.8.8")[0] == "public"
        assert qwen_common.try_classify_ip_address("not-an-ip") is None
        assert qwen_common.is_metadata_host_or_ip("metadata.google.internal") is True
        assert qwen_common.is_metadata_host_or_ip("100.100.100.200") is True
        assert qwen_common.is_metadata_host_or_ip("8.8.8.8") is False

    def test_split_http_url_and_safe_url_path(self):
        """Validates schemes, fragments, userinfo, control chars, and encoded path traversal."""
        parsed, err, _ = qwen_common.split_http_url("https://example.org/api/v1?x=1")
        assert err is None and parsed is not None
        assert qwen_common.split_http_url("about:blank", allow_about_blank=True)[1] == "about_blank"
        assert qwen_common.split_http_url("https://u:p@example.org/")[1] == "invalid"
        assert qwen_common.split_http_url("https://example.org/a#frag")[1] == "fragment"
        assert qwen_common.split_http_url("javascript:alert(1)")[1] == "scheme"
        assert qwen_common.split_http_url("https://example.org/%2e%2e/etc")[1] == "unsafe_path"
        assert qwen_common.safe_url_path("/api/items/1") is True
        assert qwen_common.safe_url_path("/api/%252e%252e/secret") is False

    def test_scope_parsing_and_raw_http_head(self):
        """Parses allowed scope, private IP opt-ins, target prefixes, and raw HTTP heads."""
        scope = (
            "## Разрешённые цели\n"
            "- https://app.example.test/api?tenant=acme\n"
            "## Allow Private IPs\n"
            "- 10.20.0.0/16\n"
            "- https://internal.local:8443/app\n"
            "## Out of Scope\n"
            "- https://excluded.example.test\n"
        )
        assert qwen_common.scope_allows_host(scope, "app.example.test") is True
        assert qwen_common.scope_allows_host(scope, "excluded.example.test") is False
        assert qwen_common.scope_has_section(scope, ("## разрешённые цели",)) is True

        hosts, nets = qwen_common.parse_scope_private_ip_opt_ins(scope)
        assert "internal.local" in hosts
        assert any(str(n) == "10.20.0.0/16" for n in nets)

        entries = qwen_common.parse_scope_target_entries(scope)
        ok_parsed, _, _ = qwen_common.split_http_url("https://app.example.test/api/users?tenant=acme&page=2")
        bad_parsed, _, _ = qwen_common.split_http_url("https://app.example.test/api/users?tenant=other")
        assert ok_parsed is not None and bad_parsed is not None
        assert qwen_common.url_in_scope_targets(ok_parsed, entries) is True
        assert qwen_common.url_in_scope_targets(bad_parsed, entries) is False

        head = qwen_common.parse_raw_http_head(
            "\r\nPOST /login HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer sec\r\n\r\n{\"u\":1}"
        )
        assert head is not None
        req_line, method, target, headers, body = head
        assert req_line == "POST /login HTTP/1.1"
        assert method == "POST"
        assert target == "/login"
        assert headers == [("Host", " app.example.test"), ("Authorization", " Bearer sec")]
        assert body == '{"u":1}'
        assert qwen_common.parse_raw_http_head("\nGET / HTTP/1.1\n\n", allow_leading_empty_lines=False) is None

    def test_scope_fail_closed_h1_boundary_canonical_ip_and_strict_raw_http_head(self):
        """Fails closed on unparseable SCOPE.md bullets, stops ## sections at # H1, canonicalizes IPs, and rejects smuggled raw HTTP heads."""
        import urllib.parse

        # Comment-only allowed-targets remains unrestricted; unparseable non-comment lines fail closed
        assert qwen_common.scope_target_section_is_active("## Разрешённые цели\n# - https://other.example\n") is False
        assert qwen_common.scope_target_section_is_active("## Разрешённые цели\n") is False
        assert qwen_common.scope_target_section_is_active("## Разрешённые цели\n- https://ok.example\n") is True
        assert qwen_common.scope_target_section_is_active("## Разрешённые цели\n- bare.example\n") is True
        assert qwen_common.parse_scope_target_entries("## Разрешённые цели\n- bare.example\n") == []
        assert qwen_common.scope_target_section_is_active("## Allowed targets\n* https://ok.example\n") is True

        # Top-level # heading closes ## Разрешённые цели so trailing bullets aren't absorbed
        h1_scope = (
            "## Разрешённые цели\n"
            "- https://main.example/api\n"
            "# Notes\n"
            "- https://extra.example/secret\n"
        )
        h1_entries = qwen_common.parse_scope_target_entries(h1_scope)
        assert [e.hostname for e in h1_entries] == ["main.example"]

        # Canonical IPv4-mapped IPv6 and full/compressed IPv6 origin normalization
        assert qwen_common.normalized_url_origin(urllib.parse.urlsplit("https://[::ffff:1.2.3.4]/x")) == (
            "https",
            "1.2.3.4",
            443,
        )
        assert qwen_common.normalized_url_origin(
            urllib.parse.urlsplit("http://[0:0:0:0:0:0:0:1]:8080/a")
        ) == ("http", "::1", 8080)
        v6_entries = qwen_common.parse_scope_target_entries("## Allowed targets\n- https://1.2.3.4/app\n")
        assert qwen_common.url_in_scope_targets(
            urllib.parse.urlsplit("https://[::ffff:1.2.3.4]:443/app/items"), v6_entries
        ) is True

        # strict=True rejects bare CR, obs-fold, whitespace before ':', VT/LS, and bad request lines
        for bad_raw in (
            "GET / HTTP/1.1\rHost: app.example\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: app.example\r\n  X-Fold: 1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : evil.example\r\n\r\n",
            "GET / HTTP/1.1\vHost: evil.example\r\n\r\n",
            "GET / HTTP/1.1\u2028Host: evil.example\r\n\r\n",
            "GET  / HTTP/1.1\r\nHost: app.example\r\n\r\n",
            "GET / NOTHTTP/1.1\r\nHost: app.example\r\n\r\n",
        ):
            assert qwen_common.parse_raw_http_head(bad_raw, allow_leading_empty_lines=False, strict=True) is None
        # Backward-compatible strict=False retains lenient behavior when explicitly requested
        assert qwen_common.parse_raw_http_head("GET / HTTP/1.1\r\nHost: app.example\r\n\r\n", strict=True) is not None

    def test_wave4_scope_negative_exclusions_and_obfuscated_metadata_ips(self):
        """Wave 4: SCOPE.md Out-of-Scope exclusions (even with empty allowlist) and obfuscated metadata IP checks."""
        import urllib.parse

        # 1) Non-canonical / obfuscated metadata & SSRF IPs detected by is_metadata_host_or_ip()
        assert qwen_common.is_metadata_host_or_ip("2852039166") is True  # 169.254.169.254
        assert qwen_common.is_metadata_host_or_ip("0xa9fea9fe") is True
        assert qwen_common.is_metadata_host_or_ip("0251.0376.0251.0376") is True
        assert qwen_common.is_metadata_host_or_ip("0") is True  # 0.0.0.0
        assert qwen_common.is_metadata_host_or_ip("0x7f000001") is False  # loopback handled by not lit[1]
        assert qwen_common.is_metadata_host_or_ip("0x08080808") is False

        # 2) ## Исключённые цели / ## Out of Scope parsing + fail-closed + CONNECT vs URL visibility
        scope_excl = (
            "## Разрешённые цели\n"
            "- https://app.example\n"
            "## Исключённые цели\n"
            "- https://app.example/logout\n"
            "- https://billing.example\n"
            "- https://app.example/admin?action=delete\n"
        )
        excl = qwen_common.parse_scope_excluded_entries(scope_excl)
        assert qwen_common.scope_excluded_section_is_active(scope_excl) is True
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://app.example/logout"), excl) is True
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://app.example/logout/confirm"), excl) is True
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://app.example/logout2"), excl) is False
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://app.example/admin?action=delete"), excl) is True
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://app.example/admin?action=view"), excl) is False

        # CONNECT blocks origin-wide (root path) exclusions but lets /logout host proceed to URL guards
        assert qwen_common.connect_excluded_by_scope("billing.example", 443, excl) is True
        assert qwen_common.connect_excluded_by_scope("app.example", 443, excl) is False

        # Unparseable non-comment exclusion line fails closed
        bad_excl = "## Out of Scope\n- bare-invalid-entry\n"
        assert qwen_common.scope_excluded_section_is_active(bad_excl) is True
        assert qwen_common.url_excluded_by_scope(urllib.parse.urlsplit("https://anything.example/"), [], active_section=True) is True
        assert qwen_common.connect_excluded_by_scope("anything.example", 443, [], active_section=True) is True

    def test_redaction_resists_redos_and_preserves_embedded_url_delimiters(self):
        """Redaction handles 65KB alphanumeric/backslash runs in linear time while redacting delimited URLs."""
        plain_65k = "A" * 65000
        with_url_65k = f"{plain_65k} https://user:secret@example.com/path"
        url_long_path = f"https://user:secret@example.com/{plain_65k}?token=tokval"
        malformed_65k = f"{plain_65k}[bad"
        malformed_creds = f"https://user:secret@[{plain_65k}?token=tokval"
        unclosed_bs = 'password="' + "\\" * 200
        unclosed_auth_bs = 'Authorization="' + "\\" * 200

        t0 = time.monotonic()
        res_plain = qwen_common.redact_secret(plain_65k)
        res_url = qwen_common.redact_secret(with_url_65k)
        res_cred = qwen_common.redact_url_credentials(url_long_path)
        res_malformed = qwen_common.redact_url_credentials(malformed_65k)
        res_malformed_creds = qwen_common.redact_url_credentials(malformed_creds)
        res_bs = qwen_common.redact_secret(unclosed_bs)
        res_auth_bs = qwen_common.redact_secret(unclosed_auth_bs)
        elapsed = time.monotonic() - t0

        assert res_plain == plain_65k
        assert res_url == f"{plain_65k} https://***@example.com/path"
        assert "user:secret" not in res_cred and "tokval" not in res_cred
        assert res_cred.startswith("https://***@example.com/")
        assert res_malformed == malformed_65k
        assert "user:secret" not in res_malformed_creds and "tokval" not in res_malformed_creds
        assert "***@[" in res_malformed_creds
        assert res_bs == unclosed_bs
        assert res_auth_bs == unclosed_auth_bs
        assert elapsed < 0.1

        for sample in (
            "url=https://u:secret@h.example/p?token=tokval",
            "foo:http://u:secret@h.example/p",
            '"https://u:secret@h.example/p"',
            "view-source:http://u:secret@h.example/p",
        ):
            scrubbed = qwen_common.redact_secret(sample)
            assert "secret" not in scrubbed
            assert "tokval" not in scrubbed
            assert "***@h.example/p" in scrubbed

        escaped_json = '{"password": "sec\\"ret\\\\val", "Authorization": "key\\"1\\\\2", "ok": 1}'
        scrubbed_json = qwen_common.redact_secret(escaped_json)
        assert "sec" not in scrubbed_json and "key" not in scrubbed_json
        assert '"password": "***"' in scrubbed_json
        assert '"Authorization": "***"' in scrubbed_json
        assert '"ok": 1' in scrubbed_json

    def test_wave7_validate_custom_headers_core_bounds_and_security(self):
        """validate_custom_headers_core enforces header count/byte bounds, duplicates, and reserved names."""
        cleaned, err_code, detail = qwen_common.validate_custom_headers_core(
            {"X-Custom-Token": "abc", "Accept": "application/json"}
        )
        assert err_code is None and detail == ""
        assert cleaned == {"x-custom-token": "abc", "accept": "application/json"}

        # Case-insensitive duplicate rejection
        dup_cleaned, dup_code, dup_detail = qwen_common.validate_custom_headers_core(
            {"X-Test": "1", "x-test": "2"}
        )
        assert dup_cleaned is None and dup_code == "duplicate" and dup_detail == "x-test"

        # Header count cap (default 16)
        too_many = {f"X-H-{i}": "v" for i in range(17)}
        _, count_code, count_detail = qwen_common.validate_custom_headers_core(too_many)
        assert count_code == "too_many" and count_detail == "16"

        # Total header byte cap (default 8192)
        too_large = {f"X-Big-{i}": "a" * 1800 for i in range(5)}
        _, size_code, size_detail = qwen_common.validate_custom_headers_core(too_large)
        assert size_code == "too_large" and size_detail == "8192"

        # Disallowed transport / forwarding / malformed headers
        for bad_hdr, exp_code in (
            ("Content-Length", "disallowed"),
            ("Transfer-Encoding", "disallowed"),
            ("Connection", "disallowed"),
            ("Proxy-Authorization", "disallowed"),
            ("X-Qwen-Bypass", "disallowed"),
            ("Bad Header", "invalid_name"),
            ("X-Evil:inject", "invalid_name"),
        ):
            _, got_code, _ = qwen_common.validate_custom_headers_core({bad_hdr: "val"})
            assert got_code == exp_code, f"expected {exp_code} for {bad_hdr!r}, got {got_code!r}"

        # Control characters in values are rejected
        _, ctl_code, _ = qwen_common.validate_custom_headers_core(
            {"X-Good": "val\r\nInjected: 1"}
        )
        assert ctl_code == "invalid_value"
