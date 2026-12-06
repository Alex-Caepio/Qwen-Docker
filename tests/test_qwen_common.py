"""Unit tests for the shared zero-dependency qwen_common module."""

from __future__ import annotations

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
        assert qwen_common.HISTORY_LIMIT == qwen_common.DEFAULT_CLOUD_HISTORY_LIMIT == 240000
        assert qwen_common.MAX_TOOL_STEPS == qwen_common.DEFAULT_CLOUD_MAX_TOOL_STEPS == 40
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
        assert default_cfg["history_limit"] == 240000
        assert default_cfg["max_steps"] == 40
        assert "num_ctx" not in default_cfg
        assert "num_predict" not in default_cfg

        cfg = qwen_common.resolve_llm_config(
            provider="openai",
            env={
                "OPENAI_API_KEY": "sk-123456",
                "LLM_MAX_STEPS": "25",
                "LLM_MAX_TOKENS": "4096",
            },
        )
        assert cfg["provider"] == "openai"
        assert cfg["model"] == qwen_common.DEFAULT_OPENAI_MODEL
        assert cfg["base_url"] == qwen_common.DEFAULT_OPENAI_URL
        assert cfg["api_key"] == "sk-123456"
        assert cfg["api_key_source"] == "env"
        assert cfg["max_steps"] == 25
        assert cfg["max_tokens"] == 4096
        assert "num_ctx" not in cfg
        assert "num_predict" not in cfg

        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="ollama", env={})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="aimlapi", env={"LLM_MAX_TOKENS": "0"})
        with pytest.raises(ValueError):
            qwen_common.resolve_llm_config(provider="openai", env={"LLM_MAX_STEPS": "abc"})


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

    def test_normalize_caido_url_treats_empty_as_default(self):
        """Empty or whitespace CAIDO_URL resolves to DEFAULT_CAIDO_URL."""
        assert qwen_common.normalize_caido_url(env={"CAIDO_URL": ""}) == qwen_common.DEFAULT_CAIDO_URL
        assert qwen_common.normalize_caido_url(env={"CAIDO_URL": "   "}) == qwen_common.DEFAULT_CAIDO_URL
        assert qwen_common.normalize_caido_url(env={"CAIDO_URL": "http://127.0.0.1:9000/"}) == "http://127.0.0.1:9000"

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

    def test_decode_utf8_bounded_and_default_auth_home(self, tmp_path):
        """decode_utf8_bounded trims broken multi-byte tails and default_auth_home checks env/state/fallback."""
        raw = "Привет".encode("utf-8")
        assert qwen_common.decode_utf8_bounded(raw[:-1], truncated=True) == "Приве"
        assert qwen_common.decode_utf8_bounded(raw, truncated=False) == "Привет"

        state_dir = tmp_path / "state-auth"
        app_dir = tmp_path / "app"
        assert (
            qwen_common.default_auth_home(
                app_dir=app_dir,
                env={"CAIDO_AUTH_HOME": "/custom/caido"},
                state_auth_dir=state_dir,
            )
            == "/custom/caido"
        )
        assert (
            qwen_common.default_auth_home(
                app_dir=app_dir,
                env={},
                state_auth_dir=state_dir,
            )
            == str((app_dir / ".auth").resolve())
        )
        state_dir.mkdir()
        assert (
            qwen_common.default_auth_home(
                app_dir=app_dir,
                env={},
                state_auth_dir=state_dir,
            )
            == str(state_dir)
        )

    def test_redaction_covers_non_bearer_auth_json_secrets_and_url_fragments(self):
        """Redacts ApiKey/Digest/AWS4 auth headers, extended headers, JSON keys, URL fragments, and malformed URLs."""
        headers = qwen_common.sanitize_headers(
            {
                "Authorization": "ApiKey my-custom-api-key",
                "X-Api-Token": "tok-xapi",
                "X-Access-Token": "tok-xacc",
                "X-CSRF-Token": "tok-csrf",
                "Private-Token": "tok-priv",
                "X-Caido-Token": "tok-caido",
            }
        )
        assert headers["Authorization"] == "***"
        assert headers["X-Api-Token"] == "***"
        assert headers["X-Access-Token"] == "***"
        assert headers["X-CSRF-Token"] == "***"
        assert headers["Private-Token"] == "***"
        assert headers["X-Caido-Token"] == "***"

        raw = (
            "Authorization: ApiKey custom-secret-111\n"
            'Authorization: Digest username="admin", realm="app", response="deadbeef999"\n'
            '{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIA123/s3, Signature=sig999"}\n'
            '{"accessToken": "caido-acc-1", "refreshToken": "caido-ref-2", "client_secret": "cs-3"}\n'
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
            "caido-acc-1",
            "caido-ref-2",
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
