"""Backward-compatible facade and CLI entrypoint for Qwen MCP client."""

from __future__ import annotations

import asyncio
import os
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import qwen_common
from qwen_client import (
    APP_DIR,
    CAIDO_MCP_SERVER_PATH,
    DEFAULT_AIMLAPI_MODEL,
    DEFAULT_AIMLAPI_URL,
    DEFAULT_CAIDO_URL,
    DEFAULT_CLOUD_HISTORY_LIMIT,
    DEFAULT_CLOUD_MAX_TOKENS,
    DEFAULT_CLOUD_MAX_TOOL_STEPS,
    DEFAULT_OLLAMA_NUM_CTX,
    DEFAULT_OLLAMA_NUM_PREDICT,
    DEFAULT_OLLAMA_URL,
    DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENAI_URL,
    FLAGS,
    HISTORY_COMPACT_PREFIX,
    HISTORY_LIMIT,
    MAX_TOOL_STEPS,
    MCP_STARTUP_TIMEOUT,
    MODEL,
    OLLAMA_TIMEOUT,
    OPENAI_TIMEOUT,
    PLAYWRIGHT_CLI_PATH,
    PROFILES_DIR,
    RETRYABLE_HTTP_STATUSES,
    SCOPE_BEGIN_DELIMITER,
    SCOPE_END_DELIMITER,
    SCOPE_MAX_BYTES,
    SCOPE_PATH,
    SYSTEM_PROMPT_PREFIX,
    ScopeReader,
    TOOL_CALL_TIMEOUT,
    TOOL_OUTPUT_MAX_CHARS,
    VALID_PROVIDERS,
    _AsyncLineReader,
    _AsyncStdinDispatcher,
    _STDOUT_LOCK,
    _apply_set_bypass,
    _call_chat_fn,
    _collect_tool_calls,
    _compact_history_if_needed,
    _emit,
    _estimate_tokens,
    _estimate_tools_bytes,
    _extract_error_detail,
    _finalize_tool_calls,
    _format_ollama_messages,
    _format_openai_messages,
    _handle_tool_call,
    _history_bytes,
    _is_complete_tool_call,
    _merge_tool_call,
    _openai_chat_url,
    _parse_positive_int_env,
    _parse_tool_index,
    _post_chat,
    _post_chat_ollama,
    _post_chat_openai,
    _raise_ollama_error,
    _raise_provider_error,
    _raise_redacted_http_error,
    _read_rpc_command,
    _read_scope,
    _redact_secret,
    _resolve_bypass_state,
    _resolve_llm_config,
    _retry_delay_seconds,
    _run_cli,
    _run_rpc,
    _run_turn,
    _safe_request_for_error,
    _sanitize_request,
    _sanitize_response_request,
    _sanitize_text,
    _validate_tool_args,
    _wait_for_approval,
    _write_stream_delta,
    _write_stream_end,
    add_mcp_server,
    build_parser,
    build_playwright_args,
    call_mcp_tool,
    cli_main,
    close_http_clients,
    default_auth_home,
    default_caido_url,
    ensure_valid_history_tail,
    format_mcp_result,
    format_system_prompt,
    main,
    normalize_schema,
    show,
    validate_caido_token_file,
)

def _harden_inherited_lock_fd(fd: int = 9) -> None:
    """Prevent child MCP/browser processes from inheriting an outer lock FD (e.g. FD 9)."""
    try:
        os.fstat(fd)
    except OSError:
        return
    try:
        os.set_inheritable(fd, False)
    except OSError:
        pass


_harden_inherited_lock_fd(9)

p = build_parser()
a = None
url = default_caido_url()
home = default_auth_home()
model = MODEL


if __name__ == "__main__":
    _harden_inherited_lock_fd(9)
    sys.exit(cli_main())
