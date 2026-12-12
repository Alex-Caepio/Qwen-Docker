"""Create chat exports from redacted snapshots independently of the transport."""

from __future__ import annotations

import json

from .constants import history_limit_for_provider, normalize_provider, now_utc_iso, redact_secret, resolve_model
from .session_store import (
    DEFAULT_SESSION_TITLE,
    clean_single_line,
    normalize_persisted_logs,
    normalize_persisted_messages,
    sanitize_saved_flags,
)


def build_export_payload(
    *,
    safe_session: dict,
    safe_flags: dict,
    safe_messages: list[dict],
    safe_logs: list[dict],
) -> dict:
    exported_at = now_utc_iso()
    lines: list[str] = [
        "# Экспорт сессии Qwen Docker",
        "",
        f"- Экспортировано: {exported_at}",
        f"- Провайдер: {safe_flags.get('provider', 'aimlapi')}",
        f"- Модель: {resolve_model(str(safe_flags.get('provider') or 'aimlapi'), str(safe_flags.get('model') or ''))}",
        "",
        "## Диалог",
        "",
    ]
    for msg in safe_messages:
        role = str(msg.get("role") or "assistant")
        ts = str(msg.get("ts") or "")
        header = f"### {role}" + (f" ({ts})" if ts else "")
        if msg.get("name"):
            header += f" — {msg['name']}"
        lines.append(header)
        lines.append("")
        if isinstance(msg.get("attachments"), list):
            for file in msg["attachments"]:
                if isinstance(file, dict) and isinstance(file.get("name"), str) and type(file.get("size")) is int:
                    lines.append(f"- Вложение: {file['name']} ({file['size']} байт)")
            lines.append("")
        if msg.get("reasoning"):
            lines.append("<details><summary>Размышления модели</summary>")
            lines.append("")
            lines.append(str(msg["reasoning"]))
            lines.append("")
            lines.append("</details>")
            lines.append("")
        if msg.get("content"):
            lines.append(str(msg["content"]))
            lines.append("")
        if msg.get("tool_calls"):
            lines.append("```json")
            lines.append(json.dumps(msg["tool_calls"], ensure_ascii=False, indent=2))
            lines.append("```")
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
    if secrets_tuple and isinstance(safe_flags.get("base_url"), str) and safe_flags["base_url"]:
        safe_flags["base_url"] = redact_secret(
            safe_flags["base_url"], extra_secrets=secrets_tuple
        )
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
