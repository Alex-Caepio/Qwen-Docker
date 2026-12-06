"""Conversation history budgeting, compaction, recovery, and provider formatting."""

from __future__ import annotations

import json

from qwen_client.config import HISTORY_COMPACT_PREFIX


def _history_bytes(h) -> int:
    """Return serialized UTF-8 byte length of conversation history."""
    return len(json.dumps(h, ensure_ascii=False).encode("utf-8"))


def _estimate_tokens(obj) -> int:
    """Estimate BPE tokens conservatively, accounting for Cyrillic/non-ASCII density."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    if not text:
        return 0
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    ascii_chars = len(text) - non_ascii
    return non_ascii + (ascii_chars + 2) // 3


def _estimate_tools_bytes(tools_or_registry) -> int:
    """Return serialized UTF-8 bytes of tool schemas, ignoring invalid mock entries."""
    if not tools_or_registry:
        return 0
    defs: list = []
    if isinstance(tools_or_registry, dict):
        for val in tools_or_registry.values():
            if isinstance(val, tuple) and len(val) >= 2 and isinstance(val[1], dict):
                defs.append(val[1])
            elif isinstance(val, dict):
                defs.append(val)
    elif isinstance(tools_or_registry, list):
        for item in tools_or_registry:
            if isinstance(item, dict):
                defs.append(item)
    if not defs:
        return 0
    try:
        return len(json.dumps(defs, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return 0


def _compact_history_if_needed(h, history_limit: int, *, tools=None):
    """Compact older messages oldest-first when history exceeds history_limit."""
    if not h:
        return h

    tools_bytes = _estimate_tools_bytes(tools)
    extra_tools_overhead = max(0, tools_bytes - 8192)
    effective_limit = max(1024, int(history_limit) - extra_tools_overhead)

    if _history_bytes(h) <= effective_limit:
        return h

    # Stage 1: shrink older tool outputs in h[1:-4], stopping once under budget.
    if len(h) > 5:
        for msg in h[1:-4]:
            if not isinstance(msg, dict) or msg.get("role") != "tool":
                continue
            content = msg.get("content")
            if (
                not isinstance(content, str)
                or len(content) <= 400
                or content.startswith(HISTORY_COMPACT_PREFIX)
            ):
                continue
            msg["content"] = HISTORY_COMPACT_PREFIX + content[:300]
            if _history_bytes(h) <= effective_limit:
                return h

    # Stage 2: shrink older large assistant/user messages in h[1:-2].
    if len(h) > 3:
        for msg in h[1:-2]:
            if not isinstance(msg, dict) or msg.get("role") not in ("assistant", "user"):
                continue
            content = msg.get("content")
            if (
                not isinstance(content, str)
                or len(content) <= 600
                or content.startswith(HISTORY_COMPACT_PREFIX)
            ):
                continue
            msg["content"] = HISTORY_COMPACT_PREFIX + content[:400]
            if _history_bytes(h) <= effective_limit:
                return h

    # Stage 3: shrink remaining tool outputs (e.g. recent multi-tool bursts).
    for msg in h[1:]:
        if not isinstance(msg, dict) or msg.get("role") != "tool":
            continue
        content = msg.get("content")
        if (
            not isinstance(content, str)
            or len(content) <= 300
            or content.startswith(HISTORY_COMPACT_PREFIX)
        ):
            continue
        msg["content"] = HISTORY_COMPACT_PREFIX + content[:200]
        if _history_bytes(h) <= effective_limit:
            return h

    # Stage 4: drop oldest complete conversation turns after h[0] while preserving valid roles.
    while len(h) > 2 and _history_bytes(h) > effective_limit:
        last_user_idx = None
        for idx in range(len(h) - 1, 0, -1):
            if isinstance(h[idx], dict) and h[idx].get("role") == "user":
                last_user_idx = idx
                break

        if last_user_idx is not None and last_user_idx > 1:
            next_user_idx = last_user_idx
            for idx in range(2, last_user_idx + 1):
                if isinstance(h[idx], dict) and h[idx].get("role") == "user":
                    next_user_idx = idx
                    break
            del h[1:next_user_idx]
            continue

        if (
            last_user_idx == 1
            and len(h) > 3
            and isinstance(h[2], dict)
            and h[2].get("role") == "assistant"
        ):
            cut = 3
            while cut < len(h) and isinstance(h[cut], dict) and h[cut].get("role") == "tool":
                cut += 1
            if cut < len(h):
                del h[2:cut]
                continue
        break

    return h


def ensure_valid_history_tail(h: list, reason_text: str) -> list:
    """Append a synthetic assistant notice if history ends with a tool message."""
    if h and isinstance(h[-1], dict) and h[-1].get("role") == "tool":
        h.append({"role": "assistant", "content": reason_text})
    return h


def _format_ollama_messages(messages) -> list[dict]:
    """Return Ollama-compatible message list (stripping tool_call_id from tool messages)."""
    formatted = []
    for msg in messages:
        if msg.get("role") == "tool" and "tool_call_id" in msg:
            formatted.append({k: v for k, v in msg.items() if k != "tool_call_id"})
        else:
            formatted.append(dict(msg))
    return formatted


def _format_openai_messages(messages) -> list[dict]:
    """Format conversation history for OpenAI-compatible /chat/completions."""
    formatted = []
    for msg_idx, msg in enumerate(messages):
        role = msg.get("role") or "user"
        if role == "tool":
            formatted.append(
                {
                    "role": "tool",
                    "tool_call_id": msg.get("tool_call_id") or "",
                    "content": msg.get("content") or "",
                }
            )
            continue
        if role == "assistant":
            entry: dict = {"role": "assistant", "content": msg.get("content") or ""}
            raw_tcs = msg.get("tool_calls") or []
            if raw_tcs:
                formatted_tcs = []
                for tc_idx, tc in enumerate(raw_tcs):
                    if not isinstance(tc, dict):
                        continue
                    fn = (
                        tc.get("function")
                        if isinstance(tc.get("function"), dict)
                        else {}
                    )
                    fn_name = fn.get("name") or ""
                    args = fn.get("arguments")
                    if isinstance(args, dict):
                        args_str = json.dumps(args, ensure_ascii=False)
                    elif args is None or args == "":
                        args_str = "{}"
                    else:
                        args_str = str(args)
                    tc_id = tc.get("id") or f"call_{msg_idx}_{tc_idx}"
                    formatted_tcs.append(
                        {
                            "id": tc_id,
                            "type": "function",
                            "function": {
                                "name": fn_name,
                                "arguments": args_str,
                            },
                        }
                    )
                if formatted_tcs:
                    entry["tool_calls"] = formatted_tcs
            formatted.append(entry)
            continue
        formatted.append({"role": role, "content": msg.get("content") or ""})
    return formatted


__all__ = [
    "_compact_history_if_needed",
    "_estimate_tokens",
    "_estimate_tools_bytes",
    "_format_ollama_messages",
    "_format_openai_messages",
    "_history_bytes",
    "ensure_valid_history_tail",
]
