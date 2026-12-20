"""Multi-session persistence, validation, migration, and atomic storage helpers."""

from __future__ import annotations

import copy
import json
import math
import os
from pathlib import Path
import re
import tempfile

from .chat_usage import normalize_evicted_usage
from .constants import (
    MAX_LOGS,
    MAX_MESSAGES,
    MAX_SAVED_SESSIONS,
    SAFE_PERSISTED_FLAG_KEYS,
    history_limit_for_provider,
    normalize_provider,
    now_iso,
    now_utc_iso,
    redact_secret,
    redact_url_credentials,
    resolve_model,
)

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
DEFAULT_SESSION_TITLE = "Сессия без названия"
_VALID_LLM_ROLES = ("user", "assistant", "tool")


def validate_session_id(raw_id: object) -> str | None:
    """Return raw_id if it strictly matches ^[A-Za-z0-9_-]{8,64}$, else None."""
    if not isinstance(raw_id, str):
        return None
    if not SESSION_ID_RE.fullmatch(raw_id):
        return None
    return raw_id


def sessions_dir_for_state_file(state_file: Path | None) -> Path | None:
    """Return the sibling sessions/ directory for state_file, or None when disabled."""
    if state_file is None:
        return None
    return state_file.parent / "sessions"


def resolve_session_path(
    sessions_dir: Path | None, session_id: object
) -> Path | None:
    """Safely resolve sessions_dir/<session_id>.json with symlink and containment checks."""
    sid = validate_session_id(session_id)
    if sid is None or sessions_dir is None:
        return None
    try:
        if sessions_dir.is_symlink():
            return None
        if sessions_dir.exists() and not sessions_dir.is_dir():
            return None
        resolved_dir = sessions_dir.resolve()
        candidate = sessions_dir / f"{sid}.json"
        if candidate.is_symlink():
            return None
        resolved_candidate = candidate.resolve()
        if resolved_candidate.parent != resolved_dir:
            return None
        return candidate
    except OSError:
        return None


def atomic_write_json(
    target: Path,
    payload_obj: dict,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
    tmp_prefix: str = ".tmp.",
) -> bool:
    """Atomically write JSON with fsync, 0600 file mode, 0700 parent dir, and symlink refusal."""
    tmp_path: str | None = None
    try:
        if target.is_symlink():
            return False
        parent = target.parent
        if parent.is_symlink():
            return False
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            return False
        try:
            os.chmod(parent, dir_mode)
        except OSError:
            pass
        payload = json.dumps(payload_obj, ensure_ascii=False)
        fd, tmp_path = tempfile.mkstemp(
            prefix=tmp_prefix, suffix=".tmp", dir=str(parent)
        )
        try:
            os.chmod(tmp_path, file_mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if target.is_symlink():
            os.unlink(tmp_path)
            return False
        os.replace(tmp_path, target)
        tmp_path = None
        try:
            os.chmod(target, file_mode)
        except OSError:
            pass
        return True
    except (OSError, ValueError, TypeError):
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False


def redact_recursive(value: object, extra_secrets: tuple[str, ...] = ()) -> object:
    """Recursively redact secrets across nested dicts, lists, and strings."""
    if isinstance(value, str):
        return redact_secret(value, extra_secrets=extra_secrets)
    if isinstance(value, list):
        return [redact_recursive(item, extra_secrets) for item in value]
    if isinstance(value, dict):
        return {k: redact_recursive(v, extra_secrets) for k, v in value.items()}
    return value


def clean_single_line(text: object, *, max_len: int = 80) -> str:
    """Normalize text to a trimmed single line bounded to max_len characters."""
    if not isinstance(text, str):
        return ""
    cleaned = " ".join(text.split())
    if not cleaned:
        return ""
    if max_len > 0 and len(cleaned) > max_len:
        if max_len > 3:
            return cleaned[: max_len - 3].rstrip() + "..."
        return cleaned[:max_len]
    return cleaned


def compute_history_bytes(history: object) -> int:
    """Return UTF-8 JSON byte length of non-empty LLM history list, or 0."""
    if not isinstance(history, list) or not history:
        return 0
    try:
        return len(json.dumps(history, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return 0


def sanitize_session_state(raw_state: object) -> dict:
    """Validate and copy persisted LLM calibration/token-limit state."""
    if not isinstance(raw_state, dict):
        return {}
    out: dict = {}
    if "learned_token_limit" in raw_state:
        ltl = raw_state.get("learned_token_limit")
        if ltl is None:
            out["learned_token_limit"] = None
        elif isinstance(ltl, int) and not isinstance(ltl, bool) and ltl > 0:
            out["learned_token_limit"] = ltl
    for key in ("token_scale", "calibration_warned_scale"):
        val = raw_state.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            fval = float(val)
            if math.isfinite(fval) and fval >= 1.0:
                out[key] = fval
    return out


def _normalize_tool_calls(
    raw_tcs: object,
    *,
    msg_idx: int,
    extra_secrets: tuple[str, ...] = (),
) -> list[dict]:
    """Validate and normalize OpenAI-format tool_calls for an assistant message."""
    if not isinstance(raw_tcs, list):
        return []
    out: list[dict] = []
    for tc_idx, tc in enumerate(raw_tcs):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict):
            continue
        fn_name = str(fn.get("name") or "").strip()
        if not fn_name:
            continue
        raw_id = tc.get("id")
        tc_id = (
            raw_id.strip()
            if isinstance(raw_id, str) and raw_id.strip()
            else f"call_{msg_idx}_{tc_idx}"
        )
        raw_args = fn.get("arguments")
        if isinstance(raw_args, dict):
            norm_args: object = redact_recursive(
                copy.deepcopy(raw_args), extra_secrets
            )
        elif isinstance(raw_args, str):
            norm_args = redact_secret(raw_args, extra_secrets=extra_secrets)
        elif raw_args is None:
            norm_args = {}
        else:
            norm_args = redact_secret(str(raw_args), extra_secrets=extra_secrets)
        out.append(
            {
                "id": tc_id,
                "type": "function",
                "function": {
                    "name": fn_name,
                    "arguments": norm_args,
                },
            }
        )
    return out


def _pair_and_clean_turns(entries: list[dict]) -> list[dict]:
    """Drop orphaned tool messages and dangling assistant tool_calls deterministically."""
    cleaned: list[dict] = []
    idx = 0
    total = len(entries)
    while idx < total:
        entry = entries[idx]
        role = entry.get("role")
        if role == "user":
            content = entry.get("content") or ""
            if content:
                cleaned.append({"role": "user", "content": content})
            idx += 1
            continue

        if role == "tool":
            # Orphaned tool outside a preceding assistant tool_calls run.
            idx += 1
            continue

        if role == "assistant":
            content = entry.get("content") or ""
            cand_tcs = entry.get("tool_calls") or []
            if not cand_tcs:
                if content:
                    cleaned.append({"role": "assistant", "content": content})
                idx += 1
                continue

            run_end = idx + 1
            while run_end < total and entries[run_end].get("role") == "tool":
                run_end += 1

            cand_ids = [str(tc["id"]) for tc in cand_tcs]
            cand_id_set = set(cand_ids)
            matched_tools: list[dict] = []
            matched_ids: set[str] = set()
            for t_idx in range(idx + 1, run_end):
                t_entry = entries[t_idx]
                t_id = str(t_entry.get("tool_call_id") or "").strip()
                if t_id and t_id in cand_id_set and t_id not in matched_ids:
                    matched_ids.add(t_id)
                    matched_tools.append(t_entry)

            kept_tcs = [tc for tc in cand_tcs if str(tc["id"]) in matched_ids]
            if kept_tcs:
                assistant_out: dict = {"role": "assistant", "content": content}
                assistant_out["tool_calls"] = kept_tcs
                cleaned.append(assistant_out)
                cleaned.extend(matched_tools)
            elif content:
                cleaned.append({"role": "assistant", "content": content})
            idx = run_end
            continue

        idx += 1
    return cleaned


def _coerce_text(raw: object) -> str:
    if isinstance(raw, str):
        return raw
    if raw is None:
        return ""
    return str(raw)


def sanitize_llm_history(
    raw_history: object, *, extra_secrets: tuple[str, ...] = ()
) -> list[dict]:
    """Sanitize and redact an OpenAI-format LLM history list."""
    if not isinstance(raw_history, list):
        return []
    normalized: list[dict] = []
    for idx, msg in enumerate(raw_history):
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role not in _VALID_LLM_ROLES:
            continue
        content = redact_secret(_coerce_text(msg.get("content")), extra_secrets=extra_secrets)
        if role == "user":
            normalized.append({"role": "user", "content": content})
        elif role == "assistant":
            tcs = _normalize_tool_calls(
                msg.get("tool_calls"), msg_idx=idx, extra_secrets=extra_secrets
            )
            item: dict = {"role": "assistant", "content": content}
            if tcs:
                item["tool_calls"] = tcs
            normalized.append(item)
        else:
            tc_id = str(msg.get("tool_call_id") or msg.get("id") or "").strip()
            t_name = str(msg.get("tool_name") or msg.get("name") or "").strip()
            tool_item: dict = {
                "role": "tool",
                "tool_call_id": tc_id,
                "content": content,
            }
            if t_name:
                tool_item["tool_name"] = t_name
            normalized.append(tool_item)
    return _pair_and_clean_turns(normalized)


def build_llm_history_from_ui_messages(
    messages: list[dict], *, extra_secrets: tuple[str, ...] = ()
) -> list[dict]:
    """Convert UI messages into valid OpenAI [user, assistant, tool] turns as fallback."""
    if not isinstance(messages, list):
        return []
    normalized: list[dict] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            continue
        if msg.get("streaming") is True or msg.get("attachment_turn"):
            continue
        role = msg.get("role")
        if role not in _VALID_LLM_ROLES:
            continue
        content = redact_secret(_coerce_text(msg.get("content")), extra_secrets=extra_secrets)
        if role == "user":
            if content.strip():
                normalized.append({"role": "user", "content": content})
        elif role == "assistant":
            tcs = _normalize_tool_calls(
                msg.get("tool_calls"), msg_idx=idx, extra_secrets=extra_secrets
            )
            item: dict = {"role": "assistant", "content": content}
            if tcs:
                item["tool_calls"] = tcs
            normalized.append(item)
        else:
            tc_id = str(msg.get("tool_call_id") or msg.get("id") or "").strip()
            t_name = str(msg.get("tool_name") or msg.get("name") or "").strip()
            tool_item: dict = {
                "role": "tool",
                "tool_call_id": tc_id,
                "content": content,
            }
            if t_name:
                tool_item["tool_name"] = t_name
            normalized.append(tool_item)
    return _pair_and_clean_turns(normalized)


def derive_session_title(
    messages: list[dict], explicit_title: str = ""
) -> str:
    """Return trimmed single-line title from explicit_title, first user message, or fallback."""
    if isinstance(explicit_title, str):
        cleaned_explicit = clean_single_line(explicit_title, max_len=120)
        if cleaned_explicit:
            return cleaned_explicit
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("role") != "user":
                continue
            cand = clean_single_line(msg.get("content"), max_len=80)
            if cand:
                return cand
    return DEFAULT_SESSION_TITLE


def derive_session_preview(messages: list[dict], *, max_len: int = 140) -> str:
    """Return a clean single-line preview from the most recent user/assistant message."""
    if not isinstance(messages, list):
        return ""
    for msg in reversed(messages):
        if not isinstance(msg, dict):
            continue
        if msg.get("role") not in ("assistant", "user"):
            continue
        cand = clean_single_line(msg.get("content"), max_len=max_len)
        if cand:
            return cand
    return ""


def normalize_persisted_messages(
    raw_msgs: object, *, extra_secrets: tuple[str, ...] = ()
) -> list[dict]:
    """Deep-copy persisted UI messages, finalize any stale streaming flag, and redact secrets."""
    if not isinstance(raw_msgs, list):
        return []
    out: list[dict] = []
    for entry in raw_msgs[-MAX_MESSAGES:]:
        if not isinstance(entry, dict):
            continue
        msg = copy.deepcopy(entry)
        if msg.get("streaming") is True:
            msg["streaming"] = False
            if msg.get("content") or msg.get("reasoning"):
                msg["interrupted"] = True
        if extra_secrets:
            msg = redact_recursive(msg, extra_secrets)
        out.append(msg)
    return out


def normalize_persisted_logs(
    raw_logs: object, *, extra_secrets: tuple[str, ...] = ()
) -> list[dict]:
    """Validate, bound, and redact persisted log entries."""
    if not isinstance(raw_logs, list):
        return []
    out: list[dict] = []
    for entry in raw_logs[-MAX_LOGS:]:
        if not isinstance(entry, dict):
            continue
        text = entry.get("text")
        if not isinstance(text, str) or not text:
            continue
        source = entry.get("source")
        seq_val = entry.get("seq")
        log_item: dict = {
            "ts": str(entry.get("ts") or now_iso()),
            "source": str(source or "session"),
            "text": redact_secret(text, extra_secrets=extra_secrets),
        }
        if isinstance(seq_val, int) and not isinstance(seq_val, bool) and seq_val > 0:
            log_item["seq"] = seq_val
        out.append(log_item)
    return out


def sanitize_saved_flags(raw_flags: object) -> dict:
    """Extract only SAFE_PERSISTED_FLAG_KEYS (excluding bypass_permissions) and scrub base_url credentials."""
    if not isinstance(raw_flags, dict):
        return {}
    safe: dict = {}
    for key in SAFE_PERSISTED_FLAG_KEYS:
        if key in raw_flags:
            val = raw_flags[key]
            if key == "base_url" and isinstance(val, str) and val:
                val = redact_url_credentials(val)
            safe[key] = val
    return safe


def build_session_summary(
    record: dict,
    *,
    active_session_id: str,
    extra_secrets: tuple[str, ...] = (),
) -> dict:
    """Build lightweight session metadata summary for UI lists and snapshots."""
    sid = str(record.get("id") or "")
    flags = record.get("flags") if isinstance(record.get("flags"), dict) else {}
    provider = normalize_provider(flags.get("provider"))
    model = resolve_model(provider, str(flags.get("model") or ""))
    raw_msgs = record.get("messages")
    messages = (
        [m for m in raw_msgs if isinstance(m, dict)]
        if isinstance(raw_msgs, list)
        else []
    )
    raw_title = derive_session_title(messages, str(record.get("title") or ""))
    title = clean_single_line(
        redact_secret(raw_title, extra_secrets=extra_secrets), max_len=120
    ) or DEFAULT_SESSION_TITLE
    raw_preview = record.get("preview")
    if not isinstance(raw_preview, str) or not raw_preview.strip():
        raw_preview = derive_session_preview(messages)
    preview = clean_single_line(
        redact_secret(raw_preview, extra_secrets=extra_secrets), max_len=140
    )
    created_at = str(record.get("created_at") or record.get("updated_at") or "")
    updated_at = str(record.get("updated_at") or created_at)
    raw_hb = record.get("history_bytes")
    history_bytes = (
        raw_hb
        if isinstance(raw_hb, int) and not isinstance(raw_hb, bool) and raw_hb >= 0
        else 0
    )
    if history_bytes == 0 and isinstance(record.get("llm_history"), list) and record["llm_history"]:
        history_bytes = compute_history_bytes(record["llm_history"])
    raw_hl = record.get("history_limit")
    history_limit = (
        raw_hl
        if isinstance(raw_hl, int) and not isinstance(raw_hl, bool) and raw_hl > 0
        else history_limit_for_provider(provider)
    )
    return {
        "id": sid,
        "title": title,
        "created_at": created_at,
        "updated_at": updated_at,
        "provider": provider,
        "model": model,
        "message_count": len(messages),
        "user_message_count": sum(1 for m in messages if m.get("role") == "user"),
        "history_bytes": history_bytes,
        "history_limit": history_limit,
        "preview": preview,
        "is_active": bool(sid and sid == active_session_id),
    }


def normalize_loaded_record(
    sid: str,
    data: dict,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict | None:
    raw_id = data.get("id")
    if raw_id is not None and raw_id != sid:
        return None
    flags = sanitize_saved_flags(data.get("flags"))
    provider = normalize_provider(flags.get("provider"))
    messages = normalize_persisted_messages(
        data.get("messages"), extra_secrets=extra_secrets
    )
    raw_llm = data.get("llm_history")
    if isinstance(raw_llm, list) and raw_llm:
        llm_history = sanitize_llm_history(raw_llm, extra_secrets=extra_secrets)
    else:
        llm_history = build_llm_history_from_ui_messages(
            messages, extra_secrets=extra_secrets
        )
    session_state = sanitize_session_state(data.get("session_state"))
    raw_hb = data.get("history_bytes")
    history_bytes = (
        raw_hb
        if isinstance(raw_hb, int) and not isinstance(raw_hb, bool) and raw_hb >= 0
        else 0
    )
    if llm_history and history_bytes == 0:
        history_bytes = compute_history_bytes(llm_history)
    elif not llm_history:
        history_bytes = 0
    raw_hl = data.get("history_limit")
    history_limit = (
        raw_hl
        if isinstance(raw_hl, int) and not isinstance(raw_hl, bool) and raw_hl > 0
        else history_limit_for_provider(provider)
    )
    logs = normalize_persisted_logs(data.get("logs"), extra_secrets=extra_secrets)
    created_at = str(data.get("created_at") or data.get("updated_at") or now_utc_iso())
    updated_at = str(data.get("updated_at") or created_at)
    raw_title = data.get("title")
    title = redact_secret(
        derive_session_title(messages, raw_title if isinstance(raw_title, str) else ""),
        extra_secrets=extra_secrets,
    )
    return {
        "version": 1,
        "id": sid,
        "title": title,
        "created_at": created_at,
        "updated_at": updated_at,
        "flags": flags,
        "messages": messages,
        "evicted_usage": normalize_evicted_usage(data.get("evicted_usage"), extra_secrets),
        "llm_history": llm_history,
        "session_state": session_state,
        "history_bytes": history_bytes,
        "history_limit": history_limit,
        "logs": logs,
    }


def load_session_record(
    sessions_dir: Path | None,
    session_id: object,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict | None:
    """Safely load and validate a saved session JSON record, or return None."""
    target = resolve_session_path(sessions_dir, session_id)
    if target is None:
        return None
    try:
        if target.is_symlink() or not target.exists() or not target.is_file():
            return None
        raw_text = target.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    return normalize_loaded_record(target.stem, data, extra_secrets=extra_secrets)


def save_session_record(
    sessions_dir: Path | None,
    record: dict,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> bool:
    """Atomically save a version-1 session record to sessions_dir/<id>.json."""
    if sessions_dir is None or not isinstance(record, dict):
        return False
    sid = validate_session_id(record.get("id"))
    target = resolve_session_path(sessions_dir, sid)
    if sid is None or target is None:
        return False

    flags = sanitize_saved_flags(record.get("flags"))
    if extra_secrets and isinstance(flags.get("base_url"), str) and flags["base_url"]:
        flags["base_url"] = redact_secret(flags["base_url"], extra_secrets=extra_secrets)
    provider = normalize_provider(flags.get("provider"))
    messages = normalize_persisted_messages(
        record.get("messages"), extra_secrets=extra_secrets
    )
    raw_llm = record.get("llm_history")
    if isinstance(raw_llm, list) and raw_llm:
        llm_history = sanitize_llm_history(raw_llm, extra_secrets=extra_secrets)
    else:
        llm_history = build_llm_history_from_ui_messages(
            messages, extra_secrets=extra_secrets
        )
    session_state = sanitize_session_state(record.get("session_state"))
    raw_hb = record.get("history_bytes")
    history_bytes = (
        raw_hb
        if isinstance(raw_hb, int) and not isinstance(raw_hb, bool) and raw_hb >= 0
        else 0
    )
    if llm_history and history_bytes == 0:
        history_bytes = compute_history_bytes(llm_history)
    raw_hl = record.get("history_limit")
    history_limit = (
        raw_hl
        if isinstance(raw_hl, int) and not isinstance(raw_hl, bool) and raw_hl > 0
        else history_limit_for_provider(provider)
    )
    logs = normalize_persisted_logs(record.get("logs"), extra_secrets=extra_secrets)
    created_at = str(record.get("created_at") or now_utc_iso())
    updated_at = str(record.get("updated_at") or created_at)
    raw_title = record.get("title")
    title = clean_single_line(
        redact_secret(
            derive_session_title(
                messages, raw_title if isinstance(raw_title, str) else ""
            ),
            extra_secrets=extra_secrets,
        ),
        max_len=120,
    ) or DEFAULT_SESSION_TITLE

    payload_obj = {
        "version": 1,
        "id": sid,
        "title": title,
        "created_at": created_at,
        "updated_at": updated_at,
        "flags": flags,
        "messages": messages,
        "evicted_usage": normalize_evicted_usage(record.get("evicted_usage"), extra_secrets),
        "llm_history": llm_history,
        "session_state": session_state,
        "history_bytes": history_bytes,
        "history_limit": history_limit,
        "logs": logs,
    }
    return atomic_write_json(
        target,
        payload_obj,
        dir_mode=0o700,
        file_mode=0o600,
        tmp_prefix=f".session.{sid}.",
    )


def delete_session_record(sessions_dir: Path | None, session_id: object) -> bool:
    """Safely delete sessions_dir/<session_id>.json, refusing symlinks/traversal."""
    target = resolve_session_path(sessions_dir, session_id)
    if target is None:
        return False
    try:
        if target.is_symlink() or not target.exists() or not target.is_file():
            return False
        target.unlink()
        return True
    except OSError:
        return False


def list_session_records(
    sessions_dir: Path | None,
    *,
    extra_secrets: tuple[str, ...] = (),
    preserve_missing_updated_at: bool = False,
) -> list[dict]:
    """Read all valid saved session records sorted newest updated_at first."""
    if sessions_dir is None:
        return []
    try:
        if sessions_dir.is_symlink() or not sessions_dir.exists() or not sessions_dir.is_dir():
            return []
        resolved_dir = sessions_dir.resolve()
        entries = list(sessions_dir.iterdir())
    except OSError:
        return []

    records: list[dict] = []
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.name.endswith(".json") or not entry.is_file():
                continue
            sid = validate_session_id(entry.stem)
            if sid is None:
                continue
            if entry.resolve().parent != resolved_dir:
                continue
            raw_text = entry.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        rec = normalize_loaded_record(sid, data, extra_secrets=extra_secrets)
        if rec is not None:
            if preserve_missing_updated_at and not data.get("updated_at"):
                # The import must not compare a generated fallback date with an actual save time.
                rec["updated_at"] = ""
            records.append(rec)

    records.sort(
        key=lambda r: (
            str(r.get("updated_at") or ""),
            str(r.get("created_at") or ""),
            str(r.get("id") or ""),
        ),
        reverse=True,
    )
    return records


def list_session_summaries(
    sessions_dir: Path | None,
    *,
    active_session_id: str,
    extra_secrets: tuple[str, ...] = (),
) -> list[dict]:
    """Return sorted summaries for all valid saved sessions."""
    records = list_session_records(sessions_dir, extra_secrets=extra_secrets)
    return [
        build_session_summary(
            rec,
            active_session_id=active_session_id,
            extra_secrets=extra_secrets,
        )
        for rec in records
    ]


def prune_old_sessions(
    sessions_dir: Path | None,
    *,
    active_session_id: str,
    max_sessions: int | None = MAX_SAVED_SESSIONS,
) -> list[str]:
    """Prune oldest inactive saved sessions beyond max_sessions; return deleted IDs."""
    if sessions_dir is None or max_sessions is None or max_sessions <= 0:
        return []
    records = list_session_records(sessions_dir)
    if len(records) <= max_sessions:
        return []

    inactive_oldest_first = [
        rec
        for rec in reversed(records)
        if rec.get("id") != active_session_id
    ]
    to_remove = len(records) - max_sessions
    removed: list[str] = []
    for rec in inactive_oldest_first:
        if len(removed) >= to_remove:
            break
        sid = str(rec.get("id") or "")
        if sid and delete_session_record(sessions_dir, sid):
            removed.append(sid)
    return removed


__all__ = [
    "DEFAULT_SESSION_TITLE",
    "MAX_SAVED_SESSIONS",
    "SESSION_ID_RE",
    "atomic_write_json",
    "build_llm_history_from_ui_messages",
    "build_session_summary",
    "clean_single_line",
    "compute_history_bytes",
    "delete_session_record",
    "derive_session_preview",
    "derive_session_title",
    "list_session_records",
    "list_session_summaries",
    "load_session_record",
    "normalize_persisted_logs",
    "normalize_loaded_record",
    "normalize_persisted_messages",
    "prune_old_sessions",
    "redact_recursive",
    "resolve_session_path",
    "sanitize_llm_history",
    "sanitize_saved_flags",
    "sanitize_session_state",
    "save_session_record",
    "sessions_dir_for_state_file",
    "validate_session_id",
]
