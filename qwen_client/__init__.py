"""Modularized MCP + LLM client runtime for Qwen-Docker."""

from __future__ import annotations

import importlib

_EXPORT_MODULES: dict[str, str] = {
    "APP_DIR": "qwen_client.config",
    "DEFAULT_AIMLAPI_MODEL": "qwen_client.config",
    "DEFAULT_AIMLAPI_URL": "qwen_client.config",
    "DEFAULT_CLOUD_HISTORY_LIMIT": "qwen_client.config",
    "DEFAULT_CLOUD_MAX_TOKENS": "qwen_client.config",
    "DEFAULT_CLOUD_MAX_TOOL_STEPS": "qwen_client.config",
    "DEFAULT_OPENAI_MODEL": "qwen_client.config",
    "DEFAULT_OPENAI_URL": "qwen_client.config",
    "FLAGS": "qwen_client.config",
    "HISTORY_COMPACT_PREFIX": "qwen_client.config",
    "HISTORY_LIMIT": "qwen_client.config",
    "MAX_TOOL_STEPS": "qwen_client.config",
    "MCP_STARTUP_TIMEOUT": "qwen_client.config",
    "OPENAI_TIMEOUT": "qwen_client.config",
    "PLAYWRIGHT_CLI_PATH": "qwen_client.config",
    "PROFILES_DIR": "qwen_client.config",
    "RETRYABLE_HTTP_STATUSES": "qwen_client.config",
    "RuntimeConfig": "qwen_client.config",
    "SCOPE_BEGIN_DELIMITER": "qwen_client.config",
    "SCOPE_END_DELIMITER": "qwen_client.config",
    "SCOPE_MAX_BYTES": "qwen_client.config",
    "SCOPE_PATH": "qwen_client.config",
    "SYSTEM_PROMPT_PREFIX": "qwen_client.config",
    "ScopeReader": "qwen_client.config",
    "TOOL_CALL_TIMEOUT": "qwen_client.config",
    "TOOL_OUTPUT_MAX_CHARS": "qwen_client.config",
    "VALID_PROVIDERS": "qwen_client.config",
    "_AsyncLineReader": "qwen_client.rpc",
    "_AsyncStdinDispatcher": "qwen_client.rpc",
    "_STDOUT_LOCK": "qwen_client.config",
    "_apply_set_bypass": "qwen_client.rpc",
    "_call_chat_fn": "qwen_client.rpc",
    "_collect_tool_calls": "qwen_client.providers",
    "_compact_history_if_needed": "qwen_client.history",
    "_emit": "qwen_client.config",
    "_estimate_tokens": "qwen_client.history",
    "_estimate_tools_bytes": "qwen_client.history",
    "_extract_error_detail": "qwen_client.redaction",
    "_finalize_tool_calls": "qwen_client.providers",
    "_format_openai_messages": "qwen_client.history",
    "_handle_tool_call": "qwen_client.rpc",
    "_history_bytes": "qwen_client.history",
    "_is_complete_tool_call": "qwen_client.providers",
    "_merge_tool_call": "qwen_client.providers",
    "_openai_chat_url": "qwen_client.providers",
    "_parse_positive_int_env": "qwen_client.config",
    "_parse_tool_index": "qwen_client.providers",
    "_post_chat": "qwen_client.providers",
    "_post_chat_openai": "qwen_client.providers",
    "_raise_provider_error": "qwen_client.redaction",
    "_raise_redacted_http_error": "qwen_client.redaction",
    "_read_rpc_command": "qwen_client.rpc",
    "_read_scope": "qwen_client.config",
    "_redact_secret": "qwen_client.redaction",
    "_resolve_bypass_state": "qwen_client.config",
    "_resolve_llm_config": "qwen_client.config",
    "_retry_delay_seconds": "qwen_client.redaction",
    "_run_cli": "qwen_client.rpc",
    "_run_rpc": "qwen_client.rpc",
    "_run_turn": "qwen_client.rpc",
    "_safe_request_for_error": "qwen_client.redaction",
    "_sanitize_request": "qwen_client.redaction",
    "_sanitize_response_request": "qwen_client.redaction",
    "_sanitize_text": "qwen_client.config",
    "_validate_tool_args": "qwen_client.rpc",
    "_wait_for_approval": "qwen_client.rpc",
    "_write_stream_delta": "qwen_client.config",
    "_write_stream_end": "qwen_client.config",
    "add_mcp_server": "qwen_client.mcp_tools",
    "build_parser": "qwen_client.config",
    "build_playwright_args": "qwen_client.mcp_tools",
    "call_mcp_tool": "qwen_client.mcp_tools",
    "cli_main": "qwen_client.app",
    "close_http_clients": "qwen_client.providers",
    "decode_utf8_bounded": "qwen_client.config",
    "ensure_valid_history_tail": "qwen_client.history",
    "format_mcp_result": "qwen_client.mcp_tools",
    "format_system_prompt": "qwen_client.config",
    "get_client_override": "qwen_client.config",
    "main": "qwen_client.app",
    "normalize_schema": "qwen_client.mcp_tools",
    "set_client_parsed_args": "qwen_client.config",
    "show": "qwen_client.config",
}

__all__ = list(_EXPORT_MODULES)


def __getattr__(name: str):
    mod_name = _EXPORT_MODULES.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
