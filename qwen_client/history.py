"""Conversation history budgeting, compaction, recovery, and provider formatting."""

from __future__ import annotations

from collections import deque
import json
import math
import re

from qwen_common import DEFAULT_CLOUD_MAX_TOKENS, decode_utf8_bounded
from qwen_client.config import HISTORY_COMPACT_PREFIX

_THINK_BLOCK_RE = re.compile(r"<think\b[^>]*>.*?</think>", re.IGNORECASE | re.DOTALL)
_UNCLOSED_LEADING_THINK_RE = re.compile(
    r"^\s*<think\b[^>]*>.*$", re.IGNORECASE | re.DOTALL
)


def _strip_think_blocks(content: str, *, has_tool_calls: bool) -> str:
    """Strip <think>...</think> blocks from assistant content while keeping valid shape."""
    if "<think" not in content.lower():
        return content
    cleaned = _THINK_BLOCK_RE.sub("", content)
    if "</think>" not in content.lower():
        cleaned = _UNCLOSED_LEADING_THINK_RE.sub("", cleaned)
    if cleaned == content:
        return content
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if not cleaned and not has_tool_calls:
        return "[thinking omitted]"
    return cleaned


def _history_bytes(h) -> int:
    """Return serialized UTF-8 byte length of conversation history."""
    return len(json.dumps(h, ensure_ascii=False).encode("utf-8"))


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _truncate_utf8_chars(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return decode_utf8_bounded(raw[:max_bytes], truncated=True)


def _count_text_chars(text: str) -> tuple[int, int]:
    """Return (non_ascii_count, ascii_count) for conservative BPE token estimation."""
    if not text:
        return 0, 0
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    return non_ascii, len(text) - non_ascii


def _estimate_tokens(obj) -> int:
    """Estimate BPE tokens conservatively, accounting for Cyrillic/non-ASCII density."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    if not text:
        return 0
    non_ascii, ascii_chars = _count_text_chars(text)
    return non_ascii + (ascii_chars + 2) // 3


def _collect_tool_defs(tools_or_registry) -> list[dict]:
    if not tools_or_registry:
        return []
    defs: list[dict] = []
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
    return defs


def _estimate_tools_bytes(tools_or_registry) -> int:
    """Return serialized UTF-8 bytes of tool schemas, ignoring invalid mock entries."""
    defs = _collect_tool_defs(tools_or_registry)
    if not defs:
        return 0
    try:
        return len(json.dumps(defs, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return 0


def _estimate_tools_tokens(tools_or_registry) -> int:
    """Return conservative token estimate for serialized tool schemas."""
    defs = _collect_tool_defs(tools_or_registry)
    if not defs:
        return 0
    try:
        return _estimate_tokens(defs)
    except (TypeError, ValueError):
        return 0


def _normalize_token_scale(token_scale: float | None) -> float:
    """Clamp calibrated token multiplier to [1.0, 5.0] for safe budget tightening."""
    if token_scale is None or isinstance(token_scale, bool):
        return 1.0
    try:
        val = float(token_scale)
    except (TypeError, ValueError):
        return 1.0
    if not math.isfinite(val) or val <= 1.0:
        return 1.0
    return min(5.0, val)


def _effective_limits(
    history_limit: int,
    *,
    tools=None,
    token_limit: int | None = None,
    max_tokens: int | None = None,
    token_scale: float = 1.0,
) -> tuple[int, int]:
    """Return (effective_byte_limit, effective_token_limit) accounting for tool schemas, max_tokens, and calibration."""
    tools_bytes = _estimate_tools_bytes(tools)
    tools_tokens = _estimate_tools_tokens(tools)
    raw_limit = int(history_limit)
    scale = _normalize_token_scale(token_scale)

    if raw_limit >= 100000:
        effective_byte_limit = max(1024, raw_limit - tools_bytes)
        out_reserve = max(0, int(max_tokens)) if max_tokens is not None else DEFAULT_CLOUD_MAX_TOKENS
        cloud_window = max(120000, raw_limit // 2)
        cloud_token_cap = max(4096, cloud_window - out_reserve - tools_tokens)
        default_cloud_tok = max(1024, (effective_byte_limit * 9) // 10)
        token_ceiling = max(105000, raw_limit // 3)
        if token_limit is not None:
            scaled_limit = max(64, int(int(token_limit) / scale)) if scale > 1.0 else int(token_limit)
            effective_token_limit = max(64, scaled_limit - tools_tokens)
        else:
            base_token_limit = min(token_ceiling, cloud_token_cap, default_cloud_tok)
            effective_token_limit = (
                max(64, int(base_token_limit / scale)) if scale > 1.0 else base_token_limit
            )
        return effective_byte_limit, effective_token_limit

    extra_tools_overhead = max(0, tools_bytes - 8192)
    effective_byte_limit = max(1024, raw_limit - extra_tools_overhead)
    if token_limit is not None:
        scaled_limit = max(64, int(int(token_limit) / scale)) if scale > 1.0 else int(token_limit)
        effective_token_limit = max(64, scaled_limit - tools_tokens)
    else:
        extra_tools_tokens = max(0, tools_tokens - 2048)
        out_reserve = max(0, int(max_tokens)) if max_tokens is not None else 0
        base_token_limit = max(
            512,
            (effective_byte_limit * 9) // 10 - extra_tools_tokens - out_reserve,
        )
        effective_token_limit = (
            max(64, int(base_token_limit / scale)) if scale > 1.0 else base_token_limit
        )
    return effective_byte_limit, effective_token_limit


def _history_over_budget(
    h, effective_byte_limit: int, effective_token_limit: int
) -> bool:
    return (
        _history_bytes(h) > effective_byte_limit
        or _estimate_tokens(h) > effective_token_limit
    )


class _IncrementalHistoryBudget:
    """Maintain exact JSON byte length and BPE token estimate incrementally in O(1) per edit."""

    def __init__(self, h: list) -> None:
        self._items = [json.dumps(m, ensure_ascii=False) for m in h]
        self._bytes = [_utf8_len(s) for s in self._items]
        counts = [_count_text_chars(s) for s in self._items]
        self._non_ascii = [c[0] for c in counts]
        self._ascii = [c[1] for c in counts]
        self.total_bytes = self._compute_total_bytes()
        self.total_non_ascii = sum(self._non_ascii)
        self.total_ascii_items = sum(self._ascii)

    def _compute_total_bytes(self) -> int:
        if not self._bytes:
            return 2
        return 2 + sum(self._bytes) + 2 * max(0, len(self._bytes) - 1)

    def over_budget(self, byte_limit: int, token_limit: int) -> bool:
        if self.total_bytes > byte_limit:
            return True
        if not self._items:
            return False
        total_ascii = self.total_ascii_items + 2 + 2 * max(0, len(self._items) - 1)
        tokens = self.total_non_ascii + (total_ascii + 2) // 3
        return tokens > token_limit

    def update(self, idx: int, msg) -> None:
        serialized = json.dumps(msg, ensure_ascii=False)
        new_b = _utf8_len(serialized)
        new_na, new_a = _count_text_chars(serialized)
        self.total_bytes += new_b - self._bytes[idx]
        self.total_non_ascii += new_na - self._non_ascii[idx]
        self.total_ascii_items += new_a - self._ascii[idx]
        self._items[idx] = serialized
        self._bytes[idx] = new_b
        self._non_ascii[idx] = new_na
        self._ascii[idx] = new_a

    def delete_slice(self, start: int, stop: int) -> None:
        del self._items[start:stop]
        del self._bytes[start:stop]
        del self._non_ascii[start:stop]
        del self._ascii[start:stop]
        self.total_bytes = self._compute_total_bytes()
        self.total_non_ascii = sum(self._non_ascii)
        self.total_ascii_items = sum(self._ascii)


def _find_last_user_idx(h: list) -> int | None:
    for idx in range(len(h) - 1, 0, -1):
        if isinstance(h[idx], dict) and h[idx].get("role") == "user":
            return idx
    return None


def _shrink_message_content(
    msg: dict,
    *,
    min_bytes: int,
    keep_bytes: int,
    force_recompact: bool = False,
) -> bool:
    """Compact msg['content'] with HISTORY_COMPACT_PREFIX when over min_bytes, shrinking strictly."""
    content = msg.get("content")
    if not isinstance(content, str):
        return False
    already = content.startswith(HISTORY_COMPACT_PREFIX)
    if already and not force_recompact:
        return False
    cur_bytes = _utf8_len(content)
    if cur_bytes <= min_bytes:
        return False
    raw = content[len(HISTORY_COMPACT_PREFIX) :] if already else content
    compacted = HISTORY_COMPACT_PREFIX + _truncate_utf8_chars(raw, keep_bytes)
    if _utf8_len(compacted) >= cur_bytes:
        return False
    msg["content"] = compacted
    return True


def _unwrap_compacted_args(args) -> tuple[str | None, bool, bool]:
    """Return (raw_text, was_dict, already_compacted) for tool_calls[*].function.arguments."""
    if isinstance(args, dict):
        marker = args.get("_compacted")
        if isinstance(marker, str) and marker.startswith(HISTORY_COMPACT_PREFIX):
            return marker[len(HISTORY_COMPACT_PREFIX) :], True, True
        return json.dumps(args, ensure_ascii=False), True, False
    if isinstance(args, str):
        stripped = args.strip()
        if stripped.startswith("{") and '"_compacted"' in stripped[:40]:
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                marker = parsed.get("_compacted")
                if isinstance(marker, str) and marker.startswith(HISTORY_COMPACT_PREFIX):
                    return marker[len(HISTORY_COMPACT_PREFIX) :], False, True
        if args.startswith(HISTORY_COMPACT_PREFIX):
            return args[len(HISTORY_COMPACT_PREFIX) :], False, True
        return args, False, False
    return None, False, False


def _compact_assistant_tool_call_args(
    msg: dict,
    *,
    min_bytes: int,
    keep_bytes: int,
    force_recompact: bool = False,
    collapse_to_empty: bool = False,
) -> bool:
    """Shrink oversized tool_calls[*].function.arguments while preserving valid JSON shape."""
    tcs = msg.get("tool_calls")
    if not isinstance(tcs, list) or not tcs:
        return False
    changed = False
    for tc in tcs:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict):
            continue
        args = fn.get("arguments")
        raw_text, was_dict, already_compacted = _unwrap_compacted_args(args)
        if raw_text is None:
            continue
        if already_compacted and not force_recompact and not collapse_to_empty:
            continue
        cur_bytes = _utf8_len(json.dumps(args, ensure_ascii=False)) if was_dict else _utf8_len(args)
        if cur_bytes <= min_bytes:
            continue
        if collapse_to_empty:
            new_val = {} if was_dict else "{}"
        else:
            compacted = HISTORY_COMPACT_PREFIX + _truncate_utf8_chars(raw_text, keep_bytes)
            new_val = (
                {"_compacted": compacted}
                if was_dict
                else json.dumps({"_compacted": compacted}, ensure_ascii=False)
            )
        new_bytes = _utf8_len(json.dumps(new_val, ensure_ascii=False)) if was_dict else _utf8_len(new_val)
        if new_bytes < cur_bytes:
            fn["arguments"] = new_val
            changed = True
    return changed


def _progressive_shrink_index(
    h: list,
    tracker: _IncrementalHistoryBudget,
    idx: int,
    effective_limit: int,
    effective_token_limit: int,
    *,
    keep_steps: tuple[int, ...] = (2400, 1200, 600, 300, 150, 60, 20),
    shrink_args: bool = False,
    allow_empty_args: bool = False,
) -> bool:
    """Progressively shrink h[idx] content and/or tool_call arguments until within budget."""
    msg = h[idx]
    if not isinstance(msg, dict):
        return False
    changed = False
    for keep in keep_steps:
        if not tracker.over_budget(effective_limit, effective_token_limit):
            return changed
        min_b = max(keep + 80, 100)
        did_c = _shrink_message_content(
            msg, min_bytes=min_b, keep_bytes=keep, force_recompact=True
        )
        did_a = (
            _compact_assistant_tool_call_args(
                msg, min_bytes=min_b, keep_bytes=keep, force_recompact=True
            )
            if shrink_args and msg.get("role") == "assistant"
            else False
        )
        if did_c or did_a:
            tracker.update(idx, msg)
            changed = True
    if (
        allow_empty_args
        and msg.get("role") == "assistant"
        and tracker.over_budget(effective_limit, effective_token_limit)
        and _compact_assistant_tool_call_args(
            msg,
            min_bytes=2,
            keep_bytes=0,
            force_recompact=True,
            collapse_to_empty=True,
        )
    ):
        tracker.update(idx, msg)
        changed = True
    return changed


def _compact_history_if_needed(
    h,
    history_limit: int,
    *,
    tools=None,
    token_limit: int | None = None,
    max_tokens: int | None = None,
    token_scale: float = 1.0,
):
    """Compact older messages oldest-first when history exceeds byte or token budget."""
    if not h:
        return h

    effective_limit, effective_token_limit = _effective_limits(
        history_limit,
        tools=tools,
        token_limit=token_limit,
        max_tokens=max_tokens,
        token_scale=token_scale,
    )
    tracker = _IncrementalHistoryBudget(h)

    if not tracker.over_budget(effective_limit, effective_token_limit):
        return h

    # Stage 0: strip dead reasoning fields and <think>...</think> blocks from history entries.
    for idx in range(1, len(h)):
        msg = h[idx]
        if not isinstance(msg, dict):
            continue
        changed = False
        for dead_key in ("reasoning_content", "reasoning"):
            if dead_key in msg:
                msg.pop(dead_key, None)
                changed = True
        if msg.get("role") == "assistant" and isinstance(msg.get("content"), str):
            stripped = _strip_think_blocks(
                msg["content"],
                has_tool_calls=bool(msg.get("tool_calls")),
            )
            if stripped != msg["content"]:
                msg["content"] = stripped
                changed = True
        if changed:
            tracker.update(idx, msg)
    if not tracker.over_budget(effective_limit, effective_token_limit):
        return h

    # Stage 1: shrink older tool outputs in h[1:-4], stopping once under budget.
    if len(h) > 5:
        for idx in range(1, len(h) - 4):
            msg = h[idx]
            if not isinstance(msg, dict) or msg.get("role") != "tool":
                continue
            if _shrink_message_content(msg, min_bytes=400, keep_bytes=300):
                tracker.update(idx, msg)
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h

    # Stage 2: shrink older large assistant/user messages in h[1:-2], protecting active user prompt.
    active_user_idx = _find_last_user_idx(h)
    if len(h) > 3:
        for idx in range(1, len(h) - 2):
            if idx == active_user_idx:
                continue
            msg = h[idx]
            if not isinstance(msg, dict) or msg.get("role") not in ("assistant", "user"):
                continue
            if _shrink_message_content(msg, min_bytes=600, keep_bytes=400):
                tracker.update(idx, msg)
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h

    # Stage 3: shrink remaining older tool outputs, protecting the newest unseen h[-1] tool result.
    if len(h) > 2:
        for idx in range(1, len(h) - 1):
            msg = h[idx]
            if not isinstance(msg, dict) or msg.get("role") != "tool":
                continue
            if _shrink_message_content(msg, min_bytes=300, keep_bytes=200):
                tracker.update(idx, msg)
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h

    # Stage 4: shrink oversized tool_calls[*].function.arguments in older assistant messages h[1:-2].
    if len(h) > 3:
        for idx in range(1, len(h) - 2):
            msg = h[idx]
            if not isinstance(msg, dict) or msg.get("role") != "assistant":
                continue
            if _compact_assistant_tool_call_args(msg, min_bytes=400, keep_bytes=200):
                tracker.update(idx, msg)
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h

    # Stage 5: drop oldest complete conversation turns after h[0] while preserving valid roles.
    while len(h) > 2 and tracker.over_budget(effective_limit, effective_token_limit):
        last_user_idx = _find_last_user_idx(h)

        if last_user_idx is not None and last_user_idx > 1:
            next_user_idx = last_user_idx
            for idx in range(2, last_user_idx + 1):
                if isinstance(h[idx], dict) and h[idx].get("role") == "user":
                    next_user_idx = idx
                    break
            del h[1:next_user_idx]
            tracker.delete_slice(1, next_user_idx)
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
                tracker.delete_slice(2, cut)
                continue
        break

    # Single-turn deadlock recovery: preserve [assistant(tool_calls) -> tool] pairing and h[1] until last resort.
    if tracker.over_budget(effective_limit, effective_token_limit):
        if len(h) > 3:
            for idx in range(2, len(h) - 1):
                _progressive_shrink_index(
                    h,
                    tracker,
                    idx,
                    effective_limit,
                    effective_token_limit,
                    keep_steps=(400, 200),
                    shrink_args=True,
                )
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h
        if len(h) > 2:
            _progressive_shrink_index(
                h,
                tracker,
                len(h) - 1,
                effective_limit,
                effective_token_limit,
                keep_steps=(2400, 1200, 600, 300, 150, 60, 20),
                shrink_args=True,
            )
            if not tracker.over_budget(effective_limit, effective_token_limit):
                return h
        if len(h) > 3:
            for idx in range(2, len(h) - 1):
                _progressive_shrink_index(
                    h,
                    tracker,
                    idx,
                    effective_limit,
                    effective_token_limit,
                    keep_steps=(120, 60, 20),
                    shrink_args=True,
                    allow_empty_args=True,
                )
                if not tracker.over_budget(effective_limit, effective_token_limit):
                    return h
        if len(h) > 2:
            _progressive_shrink_index(
                h,
                tracker,
                len(h) - 1,
                effective_limit,
                effective_token_limit,
                keep_steps=(20,),
                shrink_args=True,
                allow_empty_args=True,
            )
            if not tracker.over_budget(effective_limit, effective_token_limit):
                return h
        if len(h) >= 2 and isinstance(h[1], dict) and h[1].get("role") != "system":
            _progressive_shrink_index(
                h,
                tracker,
                1,
                effective_limit,
                effective_token_limit,
                keep_steps=(2400, 1200, 600, 300, 150, 60, 20),
                shrink_args=True,
                allow_empty_args=True,
            )

    return h


def ensure_valid_history_tail(h: list, reason_text: str) -> list:
    """Append a synthetic assistant notice if history ends with a tool message."""
    if h and isinstance(h[-1], dict) and h[-1].get("role") == "tool":
        h.append({"role": "assistant", "content": reason_text})
    return h


def _format_openai_messages(messages) -> list[dict]:
    """Format conversation history for OpenAI-compatible /chat/completions."""
    formatted = []
    pending_tool_call_ids: deque[str] = deque()
    for msg_idx, msg in enumerate(messages):
        role = msg.get("role") or "user"
        if role == "tool":
            raw_tc_id = str(msg.get("tool_call_id") or "").strip()
            if raw_tc_id:
                tc_id = raw_tc_id
                try:
                    pending_tool_call_ids.remove(raw_tc_id)
                except ValueError:
                    pass
            elif pending_tool_call_ids:
                tc_id = pending_tool_call_ids.popleft()
            else:
                tc_id = f"call_{msg_idx}_0"
            formatted.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "content": msg.get("content") or "",
                }
            )
            continue
        if role == "assistant":
            pending_tool_call_ids.clear()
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
                    tc_id = str(tc.get("id") or "").strip() or f"call_{msg_idx}_{tc_idx}"
                    pending_tool_call_ids.append(tc_id)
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
        pending_tool_call_ids.clear()
        formatted.append({"role": role, "content": msg.get("content") or ""})
    return formatted


__all__ = [
    "_compact_history_if_needed",
    "_effective_limits",
    "_estimate_tokens",
    "_estimate_tools_bytes",
    "_format_openai_messages",
    "_history_bytes",
    "_strip_think_blocks",
    "ensure_valid_history_tail",
]
