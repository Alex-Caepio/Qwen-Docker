"""Conversation history budgeting, compaction, recovery, and provider formatting."""

from __future__ import annotations

from collections import deque
import json
import math
import re

from qwen_common import DEFAULT_CLOUD_MAX_TOKENS, decode_utf8_bounded
from qwen_client.config import HISTORY_COMPACT_PREFIX

HISTORY_RECAP_PREFIX = "[сводка предыдущих шагов]\n"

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


def _truncate_utf8_head_tail(text: str, max_bytes: int) -> str:
    """Truncate text keeping 60% head and 40% tail UTF-8 bytes without splitting multi-byte chars."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    sep = "\n...\n"
    sep_bytes = len(sep.encode("utf-8"))
    if max_bytes <= sep_bytes + 48:
        return _truncate_utf8_chars(text, max_bytes)
    avail = max_bytes - sep_bytes
    head_budget = int(avail * 0.6)
    tail_budget = avail - head_budget
    head_text = decode_utf8_bounded(raw[:head_budget], truncated=True)
    tail_raw = raw[-tail_budget:] if tail_budget > 0 else b""
    start = 0
    while start < len(tail_raw) and start < 3 and (tail_raw[start] & 0xC0) == 0x80:
        start += 1
    tail_text = decode_utf8_bounded(tail_raw[start:], truncated=False)
    combined = f"{head_text}{sep}{tail_text}"
    if _utf8_len(combined) > max_bytes:
        return _truncate_utf8_chars(combined, max_bytes)
    return combined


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


DEFAULT_CLOUD_TOKEN_CEILING = 131072

_MODEL_CTX_SUFFIX_RE = re.compile(
    r"(?:^|[-_/:@])(\d+)\s*(k|m)(?=$|[-_/:@])",
    re.IGNORECASE,
)
_KNOWN_MODEL_CONTEXT_RULES: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"gemini-(?:1\.5|2(?:\.\d+)?|3(?:\.\d+)?)(?:$|[.-])"), 1_000_000),
    (re.compile(r"gpt-4\.1(?:$|[.-])"), 1_000_000),
    (re.compile(r"qwen-long(?:$|[.-])"), 1_000_000),
    (
        re.compile(r"claude-(?:3(?:[.-]|$)|4(?:[.-]|$)|sonnet-4|opus-4|haiku-4)"),
        200_000,
    ),
    (re.compile(r"(?:^|[^a-z0-9])(?:o1|o3|o4|gpt-5)(?:$|[.-])"), 200_000),
    (re.compile(r"gpt-4\.5(?:$|[.-])"), 128_000),
    (re.compile(r"gpt-4(?:o|-turbo)(?:$|[.-])"), 128_000),
    (re.compile(r"gpt-3\.5-turbo(?:$|[.-])"), 16_384),
    (re.compile(r"gpt-4(?=$|-\d{4}(?:$|[-_]))"), 8_192),
)


def infer_model_context_limit(model_name: str | None) -> int | None:
    """Infer context window size in tokens from explicit model name tags or known model families."""
    raw = str(model_name or "").strip().lower()
    if not raw:
        return None
    suffix_matches = list(_MODEL_CTX_SUFFIX_RE.finditer(raw))
    for match in reversed(suffix_matches):
        num = int(match.group(1))
        unit = match.group(2).lower()
        if unit == "m" and 1 <= num <= 16:
            return num * 1_000_000
        if unit == "k" and 2 <= num <= 4096:
            return num * 1024 if (num & (num - 1)) == 0 else num * 1000
    tail = raw.rsplit("/", 1)[-1]
    for pattern, limit in _KNOWN_MODEL_CONTEXT_RULES:
        if pattern.search(tail) or pattern.search(raw):
            return limit
    return None


def _effective_limits(
    history_limit: int,
    *,
    tools=None,
    token_limit: int | None = None,
    max_tokens: int | None = None,
    token_scale: float = 1.0,
    model_name: str | None = None,
    model_context_limit: int | None = None,
) -> tuple[int, int]:
    """Return (effective_byte_limit, effective_token_limit) accounting for tool schemas, max_tokens, model context, and calibration."""
    tools_bytes = _estimate_tools_bytes(tools)
    tools_tokens = _estimate_tools_tokens(tools)
    raw_limit = int(history_limit)
    scale = _normalize_token_scale(token_scale)

    resolved_context: int | None = None
    if (
        isinstance(model_context_limit, int)
        and not isinstance(model_context_limit, bool)
        and model_context_limit >= 256
    ):
        resolved_context = int(model_context_limit)
    elif model_name:
        resolved_context = infer_model_context_limit(model_name)

    if raw_limit >= 100000:
        effective_byte_limit = max(1024, raw_limit - tools_bytes)
        out_reserve = max(0, int(max_tokens)) if max_tokens is not None else DEFAULT_CLOUD_MAX_TOKENS
        cloud_window = max(120000, raw_limit // 2)
        cloud_token_cap = max(4096, cloud_window - out_reserve - tools_tokens)
        default_cloud_tok = max(1024, (effective_byte_limit * 9) // 10)
        token_ceiling = min(DEFAULT_CLOUD_TOKEN_CEILING, max(105000, raw_limit // 3))
        if token_limit is not None:
            scaled_limit = max(64, int(int(token_limit) / scale)) if scale > 1.0 else int(token_limit)
            effective_token_limit = max(64, scaled_limit - tools_tokens)
        elif resolved_context is not None:
            eff_out = (
                min(out_reserve, max(0, resolved_context - 512))
                if max_tokens is not None
                else min(out_reserve, max(0, resolved_context // 2))
            )
            context_prompt_cap = max(512, resolved_context - eff_out - tools_tokens)
            base_token_limit = min(context_prompt_cap, default_cloud_tok)
            effective_token_limit = (
                max(64, int(base_token_limit / scale)) if scale > 1.0 else base_token_limit
            )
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
        if resolved_context is not None:
            eff_out = min(out_reserve, max(0, resolved_context - 512))
            context_prompt_cap = max(512, resolved_context - eff_out - tools_tokens)
            base_token_limit = min(base_token_limit, context_prompt_cap)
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
    if msg.get("role") in ("tool", "assistant") and keep_bytes >= 120:
        truncated_body = _truncate_utf8_head_tail(raw, keep_bytes)
    else:
        truncated_body = _truncate_utf8_chars(raw, keep_bytes)
    compacted = HISTORY_COMPACT_PREFIX + truncated_body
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


def _compact_one_line(text: str, max_chars: int = 96) -> str:
    collapsed = " ".join((text or "").split())
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max(0, max_chars - 1)] + "…"


def _extract_dropped_recap_lines(dropped_msgs: list) -> list[str]:
    """Build concise deduplicated recap bullets from Stage 5 evicted messages."""
    prior_lines: list[str] = []
    goals: list[str] = []
    tools_used: list[str] = []
    findings: list[str] = []
    conclusions: list[str] = []

    for msg in dropped_msgs:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        raw_content = msg.get("content")
        content = raw_content if isinstance(raw_content, str) else ""
        if content.startswith(HISTORY_RECAP_PREFIX):
            for ln in content[len(HISTORY_RECAP_PREFIX) :].splitlines():
                cleaned = ln.strip()
                if cleaned:
                    prior_lines.append(cleaned)
            continue
        if role == "user":
            if content in (
                "Принято.",
                "Продолжай с учётом сводки.",
                "Продолжай с места остановки, не повторяя уже написанное.",
            ):
                continue
            snippet = _compact_one_line(content, 88)
            if snippet:
                goals.append(snippet)
        elif role == "assistant":
            if content == "Принято.":
                continue
            for tc in msg.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function")
                if not isinstance(fn, dict):
                    continue
                tname = str(fn.get("name") or "").strip()
                if not tname:
                    continue
                args = fn.get("arguments")
                arg_obj = None
                if isinstance(args, dict):
                    arg_obj = args
                elif isinstance(args, str) and args.strip().startswith("{"):
                    try:
                        parsed = json.loads(args)
                        if isinstance(parsed, dict):
                            arg_obj = parsed
                    except ValueError:
                        arg_obj = None
                detail = ""
                if isinstance(arg_obj, dict):
                    if isinstance(arg_obj.get("url"), str) and arg_obj["url"]:
                        detail = arg_obj["url"]
                    elif isinstance(arg_obj.get("command"), str) and arg_obj["command"]:
                        detail = arg_obj["command"]
                    elif isinstance(arg_obj.get("mode"), str) and arg_obj["mode"]:
                        detail = arg_obj["mode"]
                label = (
                    f"{tname}({_compact_one_line(detail, 56)})"
                    if detail
                    else tname
                )
                tools_used.append(label)
            stripped = content.lstrip()
            if stripped.startswith(HISTORY_COMPACT_PREFIX):
                stripped = stripped[len(HISTORY_COMPACT_PREFIX) :]
            lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
            if lines:
                conclusions.append(_compact_one_line(lines[-1], 96))
        elif role == "tool":
            stripped = content.lstrip()
            if stripped.startswith(HISTORY_COMPACT_PREFIX):
                stripped = stripped[len(HISTORY_COMPACT_PREFIX) :]
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                except ValueError:
                    obj = None
                if isinstance(obj, dict):
                    raw_findings = obj.get("findings")
                    if isinstance(raw_findings, list):
                        for item in raw_findings[:4]:
                            if isinstance(item, dict) and isinstance(item.get("title"), str):
                                findings.append(_compact_one_line(item["title"], 84))
                    if isinstance(obj.get("error"), str) and obj["error"].strip():
                        findings.append(f"err: {_compact_one_line(obj['error'], 72)}")

    ordered: list[str] = list(dict.fromkeys(prior_lines))
    uniq_goals = list(dict.fromkeys(goals))
    if uniq_goals:
        ordered.append("Цели: " + "; ".join(uniq_goals[-3:]))
    uniq_tools = list(dict.fromkeys(tools_used))
    if uniq_tools:
        ordered.append("Вызовы: " + ", ".join(uniq_tools[-6:]))
    uniq_findings = list(dict.fromkeys(findings))
    if uniq_findings:
        ordered.append("Находки: " + "; ".join(uniq_findings[-4:]))
    uniq_concl = list(dict.fromkeys(conclusions))
    if uniq_concl:
        ordered.append("Итоги: " + "; ".join(uniq_concl[-2:]))
    return ordered[:10]


def _fit_stage5_recap_pair(
    h: list,
    tracker: _IncrementalHistoryBudget,
    *,
    lines: list[str],
    insert_idx: int,
    pair_roles: tuple[str, str],
    ack_text: str,
    effective_limit: int,
    effective_token_limit: int,
) -> None:
    """Insert a compact, alternating-role recap pair only when budget slack safely fits it."""
    if not lines:
        return
    slack_bytes = effective_limit - tracker.total_bytes
    if slack_bytes < 260:
        return
    max_recap_bytes = min(1400, max(160, slack_bytes // 2))
    raw_recap = HISTORY_RECAP_PREFIX + "\n".join(lines)
    recap_text = _truncate_utf8_chars(raw_recap, max_recap_bytes)
    if len(recap_text) <= len(HISTORY_RECAP_PREFIX):
        return
    r1, r2 = pair_roles
    pair = [
        {"role": r1, "content": recap_text},
        {"role": r2, "content": ack_text},
    ]
    cand = list(h)
    cand[insert_idx:insert_idx] = pair
    if not _history_over_budget(cand, effective_limit, effective_token_limit):
        h[insert_idx:insert_idx] = pair
        return
    # Retry once with tighter recap cap (180B) if token budget was tight.
    tighter = _truncate_utf8_chars(raw_recap, 220)
    if len(tighter) <= len(HISTORY_RECAP_PREFIX):
        return
    pair[0]["content"] = tighter
    cand2 = list(h)
    cand2[insert_idx:insert_idx] = pair
    if not _history_over_budget(cand2, effective_limit, effective_token_limit):
        h[insert_idx:insert_idx] = pair


def _compact_history_if_needed(
    h,
    history_limit: int,
    *,
    tools=None,
    token_limit: int | None = None,
    max_tokens: int | None = None,
    token_scale: float = 1.0,
    allow_recap: bool = True,
    model_name: str | None = None,
    model_context_limit: int | None = None,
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
        model_name=model_name,
        model_context_limit=model_context_limit,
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
    dropped_msgs: list = []
    stage5_branch: str = ""
    while len(h) > 2 and tracker.over_budget(effective_limit, effective_token_limit):
        last_user_idx = _find_last_user_idx(h)

        if last_user_idx is not None and last_user_idx > 1:
            next_user_idx = last_user_idx
            for idx in range(2, last_user_idx + 1):
                if isinstance(h[idx], dict) and h[idx].get("role") == "user":
                    next_user_idx = idx
                    break
            dropped_msgs.extend(h[1:next_user_idx])
            stage5_branch = "turns"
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
                dropped_msgs.extend(h[2:cut])
                if not stage5_branch:
                    stage5_branch = "steps"
                del h[2:cut]
                tracker.delete_slice(2, cut)
                continue
        break

    if allow_recap and dropped_msgs and not tracker.over_budget(effective_limit, effective_token_limit):
        recap_lines = _extract_dropped_recap_lines(dropped_msgs)
        if stage5_branch == "turns":
            _fit_stage5_recap_pair(
                h,
                tracker,
                lines=recap_lines,
                insert_idx=1,
                pair_roles=("user", "assistant"),
                ack_text="Принято.",
                effective_limit=effective_limit,
                effective_token_limit=effective_token_limit,
            )
        elif stage5_branch == "steps" and len(h) >= 3:
            _fit_stage5_recap_pair(
                h,
                tracker,
                lines=recap_lines,
                insert_idx=2,
                pair_roles=("assistant", "user"),
                ack_text="Продолжай с учётом сводки.",
                effective_limit=effective_limit,
                effective_token_limit=effective_token_limit,
            )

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
    "DEFAULT_CLOUD_TOKEN_CEILING",
    "_compact_history_if_needed",
    "_effective_limits",
    "_estimate_tokens",
    "_estimate_tools_bytes",
    "_format_openai_messages",
    "_history_bytes",
    "_strip_think_blocks",
    "ensure_valid_history_tail",
    "infer_model_context_limit",
]
