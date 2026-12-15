"""Create chat exports from redacted snapshots independently of the transport."""

from __future__ import annotations

import json
import re

from .constants import history_limit_for_provider, normalize_provider, now_utc_iso, redact_secret, resolve_model
from .session_store import (
    DEFAULT_SESSION_TITLE,
    clean_single_line,
    normalize_persisted_logs,
    normalize_persisted_messages,
    redact_recursive,
    sanitize_saved_flags,
)

_DETAILS_CLOSE_RE = re.compile(r"</\s*details", re.IGNORECASE)
_BACKTICK_RUN_RE = re.compile(r"`{3,}")


def _code_fence(text: str) -> str:
    """Return a backtick fence longer than any triple-or-more backtick run in text."""
    runs = _BACKTICK_RUN_RE.findall(text or "")
    width = max((len(run) for run in runs), default=2) + 1
    return "`" * max(3, width)


def _sanitize_reasoning_html(text: str) -> str:
    """Prevent embedded closing details tags from escaping the reasoning disclosure block."""
    return _DETAILS_CLOSE_RE.sub("&lt;/details", text)


def build_export_payload(
    *,
    safe_session: dict,
    safe_flags: dict,
    safe_messages: list[dict],
    safe_logs: list[dict],
) -> dict:
    exported_at = now_utc_iso()
    provider_str = clean_single_line(str(safe_flags.get("provider", "aimlapi")), max_len=64)
    model_str = clean_single_line(
        resolve_model(str(safe_flags.get("provider") or "aimlapi"), str(safe_flags.get("model") or "")),
        max_len=200,
    )
    lines: list[str] = [
        "# Экспорт сессии Qwen Docker",
        "",
        f"- Экспортировано: {exported_at}",
        f"- Провайдер: {provider_str}",
        f"- Модель: {model_str}",
        "",
        "## Диалог",
        "",
    ]
    for msg in safe_messages:
        role = clean_single_line(str(msg.get("role") or "assistant"), max_len=40) or "assistant"
        ts = clean_single_line(str(msg.get("ts") or ""), max_len=64)
        header = f"### {role}" + (f" ({ts})" if ts else "")
        if msg.get("name"):
            header += f" — {clean_single_line(str(msg['name']), max_len=120)}"
        lines.append(header)
        lines.append("")
        if isinstance(msg.get("attachments"), list):
            for file in msg["attachments"]:
                if isinstance(file, dict) and isinstance(file.get("name"), str) and type(file.get("size")) is int:
                    lines.append(f"- Вложение: {clean_single_line(file['name'], max_len=240)} ({file['size']} байт)")
            lines.append("")
        if msg.get("reasoning"):
            lines.append("<details><summary>Размышления модели</summary>")
            lines.append("")
            lines.append(_sanitize_reasoning_html(str(msg["reasoning"])))
            lines.append("")
            lines.append("</details>")
            lines.append("")
        if msg.get("content"):
            lines.append(str(msg["content"]))
            lines.append("")
        if msg.get("tool_calls"):
            tool_json = json.dumps(msg["tool_calls"], ensure_ascii=False, indent=2)
            fence = _code_fence(tool_json)
            lines.append(f"{fence}json")
            lines.append(tool_json)
            lines.append(fence)
            lines.append("")

    if safe_logs:
        lines.append("## Логи")
        lines.append("")
        log_lines: list[str] = []
        for entry in safe_logs:
            if isinstance(entry, dict):
                ts = clean_single_line(str(entry.get("ts") or ""), max_len=64)
                lvl = clean_single_line(str(entry.get("level") or ""), max_len=24)
                src = clean_single_line(str(entry.get("source") or entry.get("stream") or ""), max_len=32)
                text = str(entry.get("text") or entry.get("msg") or entry.get("message") or "")
                prefix_parts = [p for p in (ts, lvl, src) if p]
                prefix = f"[{' | '.join(prefix_parts)}] " if prefix_parts else ""
                log_lines.append(f"{prefix}{text}".rstrip())
            else:
                log_lines.append(str(entry))
        log_blob = "\n".join(log_lines)
        fence = _code_fence(log_blob)
        lines.append(fence)
        lines.append(log_blob)
        lines.append(fence)
        lines.append("")

    return {
        "ok": True,
        "exported_at": exported_at,
        "session": safe_session,
        "messages": safe_messages,
        "logs": safe_logs,
        "markdown": "\n".join(lines),
    }


def export_archived(rec: dict, secrets_tuple: tuple[str, ...], default_steps: int) -> dict:
    sid = rec["id"]
    safe_flags = sanitize_saved_flags(rec.get("flags"))
    if secrets_tuple:
        redacted_flags = redact_recursive(safe_flags, extra_secrets=secrets_tuple)
        if isinstance(redacted_flags, dict):
            safe_flags = redacted_flags
    provider = normalize_provider(safe_flags.get("provider"))
    safe_title = (
        clean_single_line(
            redact_secret(str(rec.get("title") or ""), extra_secrets=secrets_tuple),
            max_len=120,
        )
        or DEFAULT_SESSION_TITLE
    )
    max_steps_val = safe_flags.get("max_steps")
    safe_session = {
        "active_session_id": sid,
        "active_session_title": safe_title,
        "status": "stopped",
        "phase": "idle",
        "flags": safe_flags,
        "history_bytes": rec.get("history_bytes", 0),
        "history_limit": rec.get("history_limit", history_limit_for_provider(provider)),
        "step": 0,
        "max_steps": (
            max_steps_val
            if isinstance(max_steps_val, int) and max_steps_val > 0
            else default_steps
        ),
        "step_limit_reached": False,
    }
    safe_messages = normalize_persisted_messages(
        rec.get("messages"), extra_secrets=secrets_tuple
    )
    safe_logs = normalize_persisted_logs(
        rec.get("logs"), extra_secrets=secrets_tuple
    )
    return build_export_payload(
        safe_session=safe_session,
        safe_flags=safe_flags,
        safe_messages=safe_messages,
        safe_logs=safe_logs,
    )
