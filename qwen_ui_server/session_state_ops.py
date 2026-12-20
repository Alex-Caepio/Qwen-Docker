"""Cohesive state persistence, startup restore, export, and session CRUD helpers."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import shutil
import tempfile
import threading
from typing import TYPE_CHECKING
import uuid

from qwen_common import DEFAULT_CLOUD_MAX_TOOL_STEPS

from .chat_export import build_export_payload, export_archived
from .chat_history import HistoryError, SAVE_ERROR
from .chat_usage import normalize_evicted_usage
from .constants import (
    MAX_LOGS,
    history_limit_for_provider,
    now_iso,
    now_utc_iso,
    redact_secret,
)
from .docker_ops import env_require_apparmor
from .session_store import (
    DEFAULT_SESSION_TITLE,
    build_llm_history_from_ui_messages,
    build_session_summary,
    clean_single_line,
    compute_history_bytes,
    derive_session_title,
    normalize_persisted_logs,
    normalize_persisted_messages,
    sanitize_llm_history,
    sanitize_saved_flags,
    sanitize_session_state,
    validate_session_id,
)
from .sqlite_history import SQLiteHistory

if TYPE_CHECKING:
    from .controller import AppController


def _build_blank_ui_state(
    *,
    safe_flags: dict,
    logs: list[dict],
    new_id: str,
    now_ts: str,
) -> dict:
    """Build an empty persisted UI state snapshot preserving sanitized flags and logs."""
    return {
        "version": 1,
        "flags": safe_flags,
        "messages": [],
        "llm_history": [],
        "session_state": {},
        "history_bytes": 0,
        "logs": logs,
        "saved_at": now_ts,
        "active_session_id": new_id,
        "active_session_title": "",
        "active_session_created_at": now_ts,
    }


def _finalize_commit_caches_unlocked(
    ctrl: AppController,
    *,
    pending_snap: dict[str, dict],
    deleted_snap: set[str],
    pruned: list[str],
    pre_rev,
    post_rev,
    seq_snap: int,
    update_history_meta: bool = True,
) -> None:
    """Reconcile pending archives/deletes, session cache entries, and revision tracking under lock."""
    ctrl.reconcile_history_meta_unlocked(
        pruned=pruned,
        deleted=deleted_snap,
        pending_archives=pending_snap,
        pre_rev=pre_rev,
        post_rev=post_rev,
        seq_snap=seq_snap,
        update_history_meta=update_history_meta,
    )


def _commit_with_error_handling(
    ctrl: AppController,
    next_state: dict,
    records: list[dict],
    secrets_tuple: tuple[str, ...],
    deleted_snap: set[str],
) -> tuple[bool, list[str], object, object]:
    """Commit state and session records via history backend, marking save error on failure."""
    pre_rev = ctrl._history.revision()
    try:
        pruned = ctrl._history.commit(next_state, records, secrets_tuple, deleted_snap)
    except (HistoryError, OSError, TypeError, ValueError):
        with ctrl._lock:
            ctrl._dirty = True
            ctrl._set_save_status_unlocked("error")
        return False, [], None, None
    post_rev = ctrl._history.revision()
    return True, pruned, pre_rev, post_rev


def load_persisted_state(
    ctrl: AppController,
) -> tuple[dict, list[dict], list[dict], str | None]:
    """Load persisted UI state from disk into controller state on startup."""
    if ctrl._history is None:
        return {}, [], [], None
    try:
        data = ctrl._history.read_state()
    except (OSError, ValueError, TypeError, HistoryError) as exc:
        if isinstance(ctrl._history, SQLiteHistory):
            raise HistoryError("Не удалось прочитать сохранённое состояние UI") from exc
        return {}, [], [], "Не удалось прочитать сохранённое состояние UI"
    if not data:
        return {}, [], [], None

    secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
    safe_flags = sanitize_saved_flags(data.get("flags"))
    restored_msgs = normalize_persisted_messages(
        data.get("messages"), extra_secrets=secrets_tuple
    )
    ctrl._evicted_usage = normalize_evicted_usage(data.get("evicted_usage"), secrets_tuple)
    restored_logs = normalize_persisted_logs(
        data.get("logs"), extra_secrets=secrets_tuple
    )

    restored_sid = validate_session_id(data.get("active_session_id"))
    ctrl._active_session_id = restored_sid or str(uuid.uuid4())
    raw_title = data.get("active_session_title")
    ctrl._active_session_title = (
        clean_single_line(
            redact_secret(raw_title, extra_secrets=secrets_tuple), max_len=120
        )
        if isinstance(raw_title, str)
        else ""
    )
    raw_created = data.get("active_session_created_at")
    saved_at = str(data.get("saved_at") or "").strip()
    ctrl._active_session_created_at = (
        raw_created.strip()
        if isinstance(raw_created, str) and raw_created.strip()
        else (saved_at or now_utc_iso())
    )
    ctrl._active_session_updated_at = saved_at or ctrl._active_session_created_at

    raw_llm = data.get("llm_history")
    if isinstance(raw_llm, list) and raw_llm:
        ctrl._llm_history = sanitize_llm_history(
            raw_llm, extra_secrets=secrets_tuple
        )
    elif restored_msgs:
        ctrl._llm_history = build_llm_history_from_ui_messages(
            restored_msgs, extra_secrets=secrets_tuple
        )
    else:
        ctrl._llm_history = []
    ctrl._llm_session_state = sanitize_session_state(data.get("session_state"))

    raw_hb = data.get("history_bytes")
    if ctrl._llm_history:
        ctrl._restored_history_bytes = (
            raw_hb
            if isinstance(raw_hb, int)
            and not isinstance(raw_hb, bool)
            and raw_hb > 0
            else compute_history_bytes(ctrl._llm_history)
        )
    else:
        ctrl._restored_history_bytes = 0
    ctrl._preserve_history_on_start = bool(ctrl._llm_history or restored_msgs)

    return safe_flags, restored_msgs, restored_logs, None


def build_ui_state_payload_unlocked(
    ctrl: AppController,
) -> tuple[dict, dict | None, tuple[str, ...]]:
    """Construct sanitized UI state and optional active session record under lock."""
    secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
    saved_at = now_utc_iso()
    record = ctrl._build_active_session_record_unlocked(secrets_tuple, updated_at=saved_at)
    # Reuse the same sanitized snapshot for both the UI and the archive.
    state = {key: record[key] for key in (
        "version", "flags", "messages", "evicted_usage", "llm_history", "session_state", "history_bytes", "logs"
    )}
    state.update(
        saved_at=saved_at,
        active_session_id=record["id"],
        active_session_title=record["title"] if ctrl._active_session_title else "",
        active_session_created_at=record["created_at"],
    )
    return state, record if ctrl._messages or ctrl._llm_history else None, secrets_tuple


def cancel_persist_timer_unlocked(ctrl: AppController) -> None:
    """Cancel any pending debounced persist timer under lock."""
    timer = ctrl._persist_timer
    if timer is not None:
        ctrl._persist_timer = None
        timer.cancel()


def run_debounced_persist(ctrl: AppController) -> None:
    """Timer callback flushing pending dirty state once debounce window elapses."""
    with ctrl._lock:
        ctrl._persist_timer = None
        should_flush = not ctrl.is_shutting_down() and ctrl._dirty
    if should_flush:
        ctrl.persist_state()


def schedule_persist_state(ctrl: AppController) -> None:
    """Schedule a debounced persist_state() flush to avoid write amplification on bursts."""
    if ctrl._history is None or ctrl.is_shutting_down():
        return
    timer_to_start: threading.Timer | None = None
    with ctrl._lock:
        if (
            ctrl.is_shutting_down()
            or not ctrl._dirty
            or ctrl._persist_timer is not None
        ):
            return
        timer = threading.Timer(
            ctrl._persist_debounce_seconds, ctrl._run_debounced_persist
        )
        timer.daemon = True
        ctrl._persist_timer = timer
        timer_to_start = timer
    if timer_to_start is not None:
        timer_to_start.start()


def persist_state_under_lock(ctrl: AppController, *, force: bool = False) -> bool:
    """Commit active UI state and queued archives/deletes while holding ctrl._persist_lock."""
    if ctrl._history is None:
        return True
    with ctrl._lock:
        cancel_persist_timer_unlocked(ctrl)
        if not ctrl._dirty and not force:
            return True
        state, record, secrets_tuple = build_ui_state_payload_unlocked(ctrl)
        ctrl._persist_seq += 1
        seq = ctrl._persist_seq
        ctrl._dirty = False
        pending = ctrl._pending_archives.copy()
        deleted = ctrl._pending_deletes.copy()
        records = list(pending.values())
        if record is not None:
            records.append(record)
    ok, pruned, pre_rev, post_rev = _commit_with_error_handling(
        ctrl, state, records, secrets_tuple, deleted
    )
    if not ok:
        return False
    with ctrl._lock:
        if record and record["id"] == ctrl._active_session_id and not ctrl._dirty:
            ctrl._active_session_updated_at = record["updated_at"]
            ctrl._sessions_cache[record["id"]] = build_session_summary(
                record, active_session_id=record["id"], extra_secrets=secrets_tuple
            )
        _finalize_commit_caches_unlocked(
            ctrl,
            pending_snap=pending,
            deleted_snap=deleted,
            pruned=pruned,
            pre_rev=pre_rev,
            post_rev=post_rev,
            seq_snap=seq,
        )
        if pruned:
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("sessions")
        ctrl._set_save_status_unlocked("pending" if ctrl._dirty else "saved")
    return True


def export_chat(ctrl: AppController) -> dict:
    """Export redacted chat messages, logs, safe session metadata, and markdown."""
    with ctrl._lock:
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
        safe_flags = ctrl._safe_flags_snapshot_unlocked(extra_secrets=secrets_tuple)
        safe_session = {
            "active_session_id": ctrl._active_session_id,
            "active_session_title": ctrl._effective_active_title_unlocked(),
            "status": ctrl._session.get("status"),
            "phase": ctrl._session.get("phase"),
            "flags": safe_flags,
            "history_bytes": ctrl._session.get("history_bytes", 0),
            "history_limit": ctrl._session.get("history_limit", 0),
            "step": ctrl._session.get("step", 0),
            "max_steps": ctrl._session.get("max_steps", DEFAULT_CLOUD_MAX_TOOL_STEPS),
            "step_limit_reached": bool(ctrl._session.get("step_limit_reached")),
        }
        safe_messages = [
            ctrl._redact_value_unlocked(copy.deepcopy(m), secrets_tuple)
            for m in ctrl._messages
        ]
        safe_logs = [
            ctrl._redact_value_unlocked(dict(entry), secrets_tuple)
            for entry in ctrl._logs
        ]

    return build_export_payload(
        safe_session=safe_session,
        safe_flags=safe_flags,
        safe_messages=safe_messages,
        safe_logs=safe_logs,
    )


def export_session(ctrl: AppController, session_id: str | None = None) -> tuple[int, dict]:
    """Export active or archived session in exact export_chat() format."""
    if session_id is None or session_id == "":
        return 200, export_chat(ctrl)
    sid = validate_session_id(session_id)
    if sid is None:
        return 400, {"error": "Некорректный идентификатор сессии"}
    with ctrl._lock:
        is_active = sid == ctrl._active_session_id
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
    if is_active:
        return 200, export_chat(ctrl)
    if ctrl._history is None:
        return 404, {"error": "Сессия не найдена"}
    with ctrl._persist_lock:
        rec = ctrl._history.get(sid, secrets_tuple)
    if rec is None:
        return 404, {"error": "Сессия не найдена"}

    return 200, export_archived(rec, secrets_tuple, ctrl._resolve_host_max_steps())


def export_sqlite_backup(ctrl: AppController) -> tuple[int, bytes | None, str]:
    """Create and read a consistent SQLite hot backup with 0o600 temp file cleanup."""
    if ctrl.is_shutting_down():
        return 503, None, "Сервер завершает работу"
    if not ctrl.is_sqlite_history():
        return 409, None, "Резервная копия доступна только для SQLite-хранилища"
    if not ctrl.persist_state():
        return 500, None, SAVE_ERROR
    with ctrl._persist_lock:
        history = ctrl._history
        if not isinstance(history, SQLiteHistory):
            return 409, None, "Резервная копия доступна только для SQLite-хранилища"
        tmp_dir = Path(tempfile.mkdtemp(prefix="qwen-db-backup-"))
        try:
            os.chmod(tmp_dir, 0o700)
            tmp_file = tmp_dir / "backup.sqlite3"
            history.backup_to(tmp_file)
            raw = tmp_file.read_bytes()
        except HistoryError as exc:
            return 500, None, str(exc)
        except OSError as exc:
            return 500, None, f"Не удалось прочитать резервную копию: {type(exc).__name__}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    if not raw.startswith(b"SQLite format 3\x00"):
        return 500, None, "Резервная копия базы повреждена."
    return 200, raw, ""


def list_sessions(
    ctrl: AppController, *, limit: int | None = None, offset: int = 0
) -> dict:
    """Return list of saved sessions and active session metadata."""
    if ctrl._history is not None:
        ctrl._sync_sessions_cache_from_disk(
            force=not isinstance(ctrl._history, SQLiteHistory)
        )
    with ctrl._lock:
        ctrl._sync_active_session_meta_unlocked()
        all_sessions = ctrl._build_sessions_snapshot_unlocked()
        if limit is not None or offset > 0:
            start = max(0, offset)
            end = start + limit if limit is not None else None
            return {
                "ok": True,
                "active_session_id": ctrl._active_session_id,
                "active_session_title": ctrl._session["active_session_title"],
                "persistence_enabled": ctrl._state_file is not None,
                "sessions": all_sessions[start:end],
                "total": len(all_sessions),
                "limit": limit,
                "offset": start,
            }
        return {
            "ok": True,
            "active_session_id": ctrl._active_session_id,
            "active_session_title": ctrl._session["active_session_title"],
            "persistence_enabled": ctrl._state_file is not None,
            "sessions": all_sessions,
        }


def save_current_session(
    ctrl: AppController, title: str | None = None
) -> tuple[int, dict]:
    """Set or update active session title and persist session to disk."""
    cleaned_title = ""
    if title is not None:
        if not isinstance(title, str):
            return 400, {"error": "Поле title должно быть строкой"}
        cleaned_title = " ".join(title.split())
        if len(cleaned_title) > 120:
            return 400, {"error": "Название сессии не должно превышать 120 символов"}

    with ctrl._lock:
        retry_only = not ctrl._messages and not ctrl._llm_history
        if retry_only and ctrl._session["save_status"] != "error":
            return 400, {"error": "Нет сообщений для сохранения сессии"}
    if retry_only:
        if not ctrl.persist_state(force=True):
            return 500, {"error": SAVE_ERROR}
        return 200, {"ok": True, "persisted": True, "state": ctrl.get_state()}

    with ctrl._lock:
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
        if cleaned_title:
            ctrl._active_session_title = clean_single_line(
                redact_secret(cleaned_title, extra_secrets=secrets_tuple),
                max_len=120,
            )
        elif not ctrl._active_session_title:
            derived = derive_session_title(ctrl._messages)
            ctrl._active_session_title = clean_single_line(
                redact_secret(derived, extra_secrets=secrets_tuple),
                max_len=120,
            )
        ctrl._active_session_updated_at = now_utc_iso()
        ctrl._sync_active_session_meta_unlocked()
        rec = ctrl._build_active_session_record_unlocked(
            secrets_tuple, updated_at=ctrl._active_session_updated_at
        )
        summary = build_session_summary(
            rec,
            active_session_id=ctrl._active_session_id,
            extra_secrets=secrets_tuple,
        )
        ctrl._dirty = True

    if not ctrl.persist_state(force=True):
        return 500, {"error": SAVE_ERROR}
    with ctrl._lock:
        ctrl._state_seq += 1
        ctrl._emit_domain_unlocked("sessions")
    state = ctrl.get_state()
    return 200, {
        "ok": True,
        "session": summary,
        "persisted": ctrl._history is not None,
        "sessions": state["sessions"],
        "state": state,
    }


def load_session(ctrl: AppController, session_id: str) -> tuple[int, dict]:
    """Auto-archive active non-empty session, restore target session, and sync live container."""
    sid = validate_session_id(session_id)
    if sid is None:
        return 400, {"error": "Некорректный идентификатор сессии"}

    with ctrl._lock:
        status = ctrl._session.get("status")
        if status == "running" and ctrl._turn_busy_unlocked():
            return 409, {
                "error": "Нельзя переключить сессию во время выполнения запроса"
            }
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
        is_same_active = sid == ctrl._active_session_id
        active_non_empty = bool(ctrl._messages) or bool(ctrl._llm_history)
        active_fallback_rec = (
            ctrl._build_active_session_record_unlocked(secrets_tuple)
            if (is_same_active and active_non_empty)
            else None
        )

    if ctrl._history is None:
        return 404, {"error": "Сохранение сессий отключено"}

    if active_non_empty and not ctrl.persist_state(force=True):
        return 500, {"error": SAVE_ERROR}
    with ctrl._persist_lock:
        try:
            target_record = ctrl._history.get(sid, secrets_tuple)
        except HistoryError:
            return 500, {"error": SAVE_ERROR}
        if target_record is None and active_fallback_rec is not None:
            target_record = active_fallback_rec
        if target_record is None:
            return 404, {"error": "Сессия не найдена"}

        archive_record: dict | None = None
        sync_payload: dict | None = None
        snap_gen = 0
        snap_proc = None
        should_send_live = False

        with ctrl._lock:
            cancel_persist_timer_unlocked(ctrl)
            status = ctrl._session.get("status")
            if status == "running" and ctrl._turn_busy_unlocked():
                return 409, {
                    "error": "Нельзя переключить сессию во время выполнения запроса"
                }
            secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
            if (
                ctrl._active_session_id != sid
                and (ctrl._messages or ctrl._llm_history)
                and ctrl._history is not None
            ):
                archive_record = ctrl._build_active_session_record_unlocked(
                    secrets_tuple
                )

            restored_messages = normalize_persisted_messages(
                target_record.get("messages"), extra_secrets=secrets_tuple
            )
            raw_llm = target_record.get("llm_history")
            if isinstance(raw_llm, list) and raw_llm:
                restored_llm = sanitize_llm_history(
                    raw_llm, extra_secrets=secrets_tuple
                )
            elif restored_messages:
                restored_llm = build_llm_history_from_ui_messages(
                    restored_messages, extra_secrets=secrets_tuple
                )
            else:
                restored_llm = []
            restored_ss = sanitize_session_state(target_record.get("session_state"))

            raw_rec_flags = target_record.get("flags")
            rec_flags = (
                sanitize_saved_flags(raw_rec_flags)
                if isinstance(raw_rec_flags, dict)
                else {}
            )
            cur_flags = dict(ctrl._session.get("flags") or {})
            merged_flags = dict(cur_flags)
            if (
                "provider" in rec_flags
                and rec_flags["provider"] != cur_flags.get("provider")
            ):
                if "model" not in rec_flags:
                    merged_flags["model"] = ""
                if "base_url" not in rec_flags:
                    merged_flags["base_url"] = ""
            merged_flags.update(rec_flags)
            if status != "running":
                merged_flags["bypass_permissions"] = False
            safe_flags = ctrl._sanitize_flags_dict(
                merged_flags, env_req_aa=env_require_apparmor()
            )

            prov = str(safe_flags.get("provider") or "aimlapi")
            eff_hist_limit = (
                safe_flags["history_limit"]
                if safe_flags.get("history_limit") is not None
                else history_limit_for_provider(prov)
            )
            eff_max_steps = (
                safe_flags["max_steps"]
                if safe_flags.get("max_steps") is not None
                else ctrl._resolve_host_max_steps()
            )
            raw_hb = target_record.get("history_bytes")
            if restored_llm:
                eff_hb = (
                    raw_hb
                    if isinstance(raw_hb, int)
                    and not isinstance(raw_hb, bool)
                    and raw_hb > 0
                    else compute_history_bytes(restored_llm)
                )
            else:
                eff_hb = 0

            created_at = str(target_record.get("created_at") or now_utc_iso())
            saved_at = now_utc_iso()
            raw_title = clean_single_line(
                redact_secret(
                    str(target_record.get("title") or ""),
                    extra_secrets=secrets_tuple,
                ),
                max_len=120,
            )
            if raw_title == DEFAULT_SESSION_TITLE and not any(
                isinstance(m, dict) and m.get("role") == "user"
                for m in restored_messages
            ):
                next_title = ""
            else:
                next_title = raw_title

            loaded_title_for_record = next_title or derive_session_title(
                restored_messages
            )
            loaded_log_entry = {
                "seq": ctrl._log_seq + 1,
                "ts": now_iso(),
                "source": "session",
                "text": f"Загружена сессия: {next_title or sid}",
            }
            next_logs = [
                ctrl._redact_value_unlocked(dict(entry), secrets_tuple)
                for entry in ctrl._logs
            ]
            next_logs.append(ctrl._redact_value_unlocked(dict(loaded_log_entry), secrets_tuple))
            next_logs = next_logs[-MAX_LOGS:]

            next_flags_for_disk = sanitize_saved_flags(safe_flags)
            if (
                secrets_tuple
                and isinstance(next_flags_for_disk.get("base_url"), str)
                and next_flags_for_disk["base_url"]
            ):
                next_flags_for_disk["base_url"] = redact_secret(
                    next_flags_for_disk["base_url"], extra_secrets=secrets_tuple
                )

            next_record = {
                "version": 1,
                "id": sid,
                "title": clean_single_line(
                    redact_secret(loaded_title_for_record, extra_secrets=secrets_tuple),
                    max_len=120,
                )
                or DEFAULT_SESSION_TITLE,
                "created_at": created_at,
                "updated_at": saved_at,
                "flags": next_flags_for_disk,
                "messages": ctrl._redact_value_unlocked(
                    copy.deepcopy(restored_messages), secrets_tuple
                ),
                "evicted_usage": target_record["evicted_usage"],
                "llm_history": ctrl._redact_value_unlocked(
                    copy.deepcopy(restored_llm), secrets_tuple
                ),
                "session_state": copy.deepcopy(restored_ss),
                "history_bytes": eff_hb,
                "history_limit": eff_hist_limit,
                "logs": next_logs,
            }
            next_state = {
                key: next_record[key]
                for key in (
                    "version",
                    "flags",
                    "messages",
                    "evicted_usage",
                    "llm_history",
                    "session_state",
                    "history_bytes",
                    "logs",
                )
            }
            next_state.update(
                saved_at=saved_at,
                active_session_id=sid,
                active_session_title=next_title,
                active_session_created_at=created_at,
            )

            pending_snap = ctrl._pending_archives.copy()
            deleted_snap = ctrl._pending_deletes.copy()
            records = [
                rec
                for aid, rec in pending_snap.items()
                if aid not in (sid, (archive_record or {}).get("id"))
            ]
            if archive_record is not None:
                records.append(archive_record)
            if restored_messages or restored_llm:
                records.append(next_record)
            seq_snap = ctrl._persist_seq + 1
            ctrl._persist_seq = seq_snap

        ok, pruned, pre_rev, post_rev = _commit_with_error_handling(
            ctrl, next_state, records, secrets_tuple, deleted_snap
        )
        if not ok:
            return 500, {"error": SAVE_ERROR}

        with ctrl._lock:
            ctrl._active_session_id = sid
            ctrl._active_session_created_at = created_at
            ctrl._active_session_updated_at = saved_at
            ctrl._active_session_title = next_title
            if archive_record is not None:
                ctrl._sessions_cache[archive_record["id"]] = build_session_summary(
                    archive_record,
                    active_session_id=sid,
                    extra_secrets=secrets_tuple,
                )

            ctrl._messages = restored_messages
            ctrl._evicted_usage = next_record["evicted_usage"]
            ctrl._llm_history = restored_llm
            ctrl._llm_session_state = restored_ss
            ctrl._preserve_history_on_start = bool(
                restored_llm or restored_messages
            )
            ctrl._streaming_msg_by_id.clear()
            ctrl._pending_approval = None
            ctrl._pending_args_by_id.clear()
            ctrl._session["flags"] = safe_flags
            ctrl._session["history_limit"] = eff_hist_limit
            ctrl._session["max_steps"] = eff_max_steps
            ctrl._session["history_bytes"] = eff_hb
            ctrl._session["step"] = 0
            ctrl._session["step_limit_reached"] = False
            ctrl._session["active_tool"] = None
            ctrl._session["last_error"] = None
            ctrl._scope["dirty_since_session"] = False

            ctrl._sync_llm_health_for_flags_unlocked(safe_flags)
            ctrl._sync_active_session_meta_unlocked()
            loaded_summary = build_session_summary(
                next_record if (restored_messages or restored_llm) else target_record,
                active_session_id=sid,
                extra_secrets=secrets_tuple,
            )
            if restored_messages or restored_llm or sid in ctrl._sessions_cache:
                ctrl._sessions_cache[sid] = loaded_summary
            _finalize_commit_caches_unlocked(
                ctrl,
                pending_snap=pending_snap,
                deleted_snap=deleted_snap,
                pruned=pruned,
                pre_rev=pre_rev,
                post_rev=post_rev,
                seq_snap=seq_snap,
            )
            ctrl._dirty = False
            ctrl._set_save_status_unlocked("saved")

            ctrl._log_seq = loaded_log_entry["seq"]
            ctrl._logs.append(loaded_log_entry)
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("state")

            snap_gen = ctrl._session_gen
            snap_proc = ctrl._client_proc
            should_send_live = (
                ctrl._session.get("status") == "running"
                and (snap_proc is not None or ctrl._has_custom_send_rpc())
            )
            if should_send_live:
                sync_payload = {
                    "cmd": "set_history",
                    "history": copy.deepcopy(restored_llm),
                    "session_state": copy.deepcopy(restored_ss),
                }

    synced_live = False
    if should_send_live and sync_payload is not None:
        ok_sync, err_sync = ctrl._send_rpc_cmd(
            sync_payload,
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if ok_sync:
            synced_live = True
        else:
            ctrl.append_log(
                "warning",
                f"Не удалось синхронизировать историю с контейнером: {err_sync or 'ошибка RPC'}",
            )

    return 200, {
        "ok": True,
        "state": ctrl.get_state(),
        "synced_live": synced_live,
    }


def rename_session(
    ctrl: AppController, session_id: str, title: str
) -> tuple[int, dict]:
    """Validate and update title for active or archived session."""
    sid = validate_session_id(session_id)
    if sid is None:
        return 400, {"error": "Некорректный идентификатор сессии"}
    if not isinstance(title, str):
        return 400, {"error": "Поле title должно быть строкой"}
    cleaned = " ".join(title.split())
    if not cleaned:
        return 400, {"error": "Название сессии не должно быть пустым"}
    if len(cleaned) > 120:
        return 400, {"error": "Название сессии не должно превышать 120 символов"}

    with ctrl._lock:
        is_active = sid == ctrl._active_session_id
        secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
        safe_title = clean_single_line(
            redact_secret(cleaned, extra_secrets=secrets_tuple),
            max_len=120,
        ) or DEFAULT_SESSION_TITLE
        active_id_snap = ctrl._active_session_id

    summary: dict | None = None
    if not is_active:
        if ctrl._history is None:
            return 404, {"error": "Сессия не найдена"}
        with ctrl._persist_lock:
            pre_rev = ctrl._history.revision()
            rec = ctrl._history.get(sid, secrets_tuple)
            if rec is None:
                return 404, {"error": "Сессия не найдена"}
            rec["title"] = safe_title
            try:
                ctrl._history.put(rec, secrets_tuple)
            except HistoryError:
                return 500, {"error": SAVE_ERROR}
            post_rev = ctrl._history.revision()
            summary = build_session_summary(
                rec,
                active_session_id=active_id_snap,
                extra_secrets=secrets_tuple,
            )
        with ctrl._lock:
            if ctrl._history_revision == pre_rev:
                ctrl._history_revision = post_rev
            ctrl._sessions_cache[sid] = summary
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("sessions")
    else:
        with ctrl._lock:
            ctrl._active_session_title = safe_title
            ctrl._sync_active_session_meta_unlocked()
            active_rec = ctrl._build_active_session_record_unlocked(secrets_tuple)
            summary = build_session_summary(
                active_rec,
                active_session_id=ctrl._active_session_id,
                extra_secrets=secrets_tuple,
            )
            if ctrl._state_file is not None and (
                ctrl._messages or ctrl._llm_history
            ):
                ctrl._sessions_cache[sid] = summary
            ctrl._dirty = True
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("sessions")
        if not ctrl.persist_state(force=True):
            return 500, {"error": SAVE_ERROR}

    state = ctrl.get_state()
    return 200, {
        "ok": True,
        "session": summary,
        "persisted": ctrl._history is not None,
        "sessions": state["sessions"],
        "state": state,
    }


def delete_session(ctrl: AppController, session_id: str) -> tuple[int, dict]:
    """Delete archived or idle active session cleanly."""
    sid = validate_session_id(session_id)
    if sid is None:
        return 400, {"error": "Некорректный идентификатор сессии"}

    with ctrl._lock:
        is_active = sid == ctrl._active_session_id
        status = ctrl._session.get("status")
        if is_active and status == "running" and ctrl._turn_busy_unlocked():
            return 409, {
                "error": "Нельзя удалить активную сессию во время выполнения запроса"
            }

    if not is_active:
        if ctrl._history is None:
            return 404, {"error": "Сессия не найдена"}
        with ctrl._persist_lock:
            pre_rev = ctrl._history.revision()
            try:
                deleted = ctrl._history.delete(sid)
            except HistoryError as exc:
                return 500, {"error": str(exc)}
            post_rev = ctrl._history.revision()
        if not deleted:
            return 404, {"error": "Сессия не найдена"}
        with ctrl._lock:
            if ctrl._history_revision == pre_rev:
                ctrl._history_revision = post_rev
            ctrl._sessions_cache.pop(sid, None)
            ctrl._labels.pop(sid, None)
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("sessions")
        state = ctrl.get_state()
        return 200, {"ok": True, "sessions": state["sessions"], "state": state}

    with ctrl._persist_lock:
        exists_on_disk = False
        if ctrl._history is not None:
            try:
                exists_on_disk = ctrl._history.get(sid) is not None
            except HistoryError as exc:
                return 500, {"error": str(exc)}

        with ctrl._lock:
            cancel_persist_timer_unlocked(ctrl)
            status = ctrl._session.get("status")
            if status == "running" and ctrl._turn_busy_unlocked():
                return 409, {
                    "error": "Нельзя удалить активную сессию во время выполнения запроса"
                }
            active_non_empty = bool(ctrl._messages) or bool(ctrl._llm_history)
            if not active_non_empty and not exists_on_disk:
                return 404, {"error": "Сессия не найдена"}

            snap_gen = ctrl._session_gen
            snap_proc = ctrl._client_proc
            should_send_new = status == "running" and (
                snap_proc is not None or ctrl._has_custom_send_rpc()
            )
            secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
            new_id = str(uuid.uuid4())
            now_ts = now_utc_iso()
            del_log_entry = {
                "seq": ctrl._log_seq + 1,
                "ts": now_iso(),
                "source": "session",
                "text": "Активная сессия удалена.",
            }
            next_logs = [
                ctrl._redact_value_unlocked(dict(entry), secrets_tuple)
                for entry in ctrl._logs
            ]
            next_logs.append(
                ctrl._redact_value_unlocked(dict(del_log_entry), secrets_tuple)
            )
            next_logs = next_logs[-MAX_LOGS:]
            safe_flags = ctrl._safe_flags_snapshot_unlocked(
                extra_secrets=secrets_tuple
            )
            next_state = _build_blank_ui_state(
                safe_flags=safe_flags,
                logs=next_logs,
                new_id=new_id,
                now_ts=now_ts,
            )
            pending_snap = {
                aid: rec
                for aid, rec in ctrl._pending_archives.items()
                if aid != sid
            }
            deleted_snap = set(ctrl._pending_deletes) | {sid}
            records = list(pending_snap.values())
            seq_snap = ctrl._persist_seq + 1
            ctrl._persist_seq = seq_snap

        pruned: list[str] = []
        pre_rev = None
        post_rev = None
        if ctrl._history is not None:
            ok, pruned, pre_rev, post_rev = _commit_with_error_handling(
                ctrl, next_state, records, secrets_tuple, deleted_snap
            )
            if not ok:
                return 500, {"error": SAVE_ERROR}

        with ctrl._lock:
            ctrl._reset_active_session_unlocked(new_id=new_id)
            ctrl._sessions_cache.pop(sid, None)
            ctrl._labels.pop(sid, None)
            ctrl._pending_archives.pop(sid, None)
            _finalize_commit_caches_unlocked(
                ctrl,
                pending_snap=pending_snap,
                deleted_snap=deleted_snap,
                pruned=pruned,
                pre_rev=pre_rev,
                post_rev=post_rev,
                seq_snap=seq_snap,
            )
            ctrl._dirty = False
            ctrl._set_save_status_unlocked(
                "saved" if ctrl._history is not None else "disabled"
            )
            ctrl._log_seq = del_log_entry["seq"]
            ctrl._logs.append(del_log_entry)
            ctrl._state_seq += 1
            ctrl._emit_domain_unlocked("state")

    if should_send_new:
        ctrl._send_rpc_cmd(
            {"cmd": "new"},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )

    state = ctrl.get_state()
    return 200, {"ok": True, "sessions": state["sessions"], "state": state}


def new_chat(ctrl: AppController) -> tuple[int, dict]:
    """Start a fresh blank chat session, archiving any non-empty idle conversation."""
    archive_record: dict | None = None
    send_to_container = False
    snap_gen = 0
    snap_proc = None
    with ctrl._persist_lock:
        if not ctrl._persist_state_under_lock():
            return 500, {"error": SAVE_ERROR}
        with ctrl._lock:
            cancel_persist_timer_unlocked(ctrl)
            status = ctrl._session["status"]
            snap_gen = ctrl._session_gen
            snap_proc = ctrl._client_proc
            if status == "running":
                if ctrl._turn_busy_unlocked():
                    return 409, {
                        "error": "Нельзя очистить чат во время выполнения запроса"
                    }
                send_to_container = True
            else:
                secrets_tuple = ctrl._all_persisted_redact_secrets_unlocked()
                if (ctrl._messages or ctrl._llm_history) and ctrl._history is not None:
                    archive_record = ctrl._build_active_session_record_unlocked(
                        secrets_tuple
                    )
                new_id = str(uuid.uuid4())
                now_ts = now_utc_iso()
                next_logs = [
                    ctrl._redact_value_unlocked(dict(entry), secrets_tuple)
                    for entry in ctrl._logs
                ]
                safe_flags = ctrl._safe_flags_snapshot_unlocked(
                    extra_secrets=secrets_tuple
                )
                next_state = _build_blank_ui_state(
                    safe_flags=safe_flags,
                    logs=next_logs,
                    new_id=new_id,
                    now_ts=now_ts,
                )
                pending_snap = ctrl._pending_archives.copy()
                deleted_snap = ctrl._pending_deletes.copy()
                records = [
                    rec
                    for aid, rec in pending_snap.items()
                    if aid != (archive_record or {}).get("id")
                ]
                if archive_record is not None:
                    records.append(archive_record)
                seq_snap = ctrl._persist_seq + 1
                ctrl._persist_seq = seq_snap

        if not send_to_container:
            pruned: list[str] = []
            pre_rev = None
            post_rev = None
            if ctrl._history is not None:
                ok, pruned, pre_rev, post_rev = _commit_with_error_handling(
                    ctrl, next_state, records, secrets_tuple, deleted_snap
                )
                if not ok:
                    return 500, {"error": SAVE_ERROR}

            with ctrl._lock:
                if archive_record is not None:
                    ctrl._sessions_cache[archive_record["id"]] = build_session_summary(
                        archive_record,
                        active_session_id=new_id,
                        extra_secrets=secrets_tuple,
                    )
                ctrl._reset_active_session_unlocked(new_id=new_id)
                _finalize_commit_caches_unlocked(
                    ctrl,
                    pending_snap=pending_snap,
                    deleted_snap=deleted_snap,
                    pruned=pruned,
                    pre_rev=pre_rev,
                    post_rev=post_rev,
                    seq_snap=seq_snap,
                )
                ctrl._dirty = False
                ctrl._set_save_status_unlocked(
                    "saved" if ctrl._history is not None else "disabled"
                )
                ctrl._state_seq += 1
                ctrl._emit_domain_unlocked("state")

    if send_to_container:
        ok, err = ctrl._send_rpc_cmd(
            {"cmd": "new"},
            expected_gen=snap_gen,
            expected_proc=snap_proc,
        )
        if not ok:
            with ctrl._lock:
                if ctrl._session_gen != snap_gen:
                    return 409, {"error": "Сессия перезапущена или остановлена"}
            return 500, {"error": err or "Ошибка отправки /new"}
    return 200, {"ok": True}
