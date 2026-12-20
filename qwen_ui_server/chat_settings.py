"""Operations on local chat preferences, organization and cost estimates."""

from __future__ import annotations

from typing import TYPE_CHECKING
import uuid

from . import chat_usage
from .chat_history import HistoryError
from .constants import MAX_SAVED_SESSIONS, VALID_PROVIDERS, now_utc_iso, validate_model_name
from .session_store import build_session_summary, clean_single_line, validate_session_id
from .sqlite_history import PinLimitReached, SQLiteHistory

if TYPE_CHECKING:
    from .controller import AppController


class ChatSettings:
    def __init__(self, controller: AppController) -> None:
        self._controller = controller

    def usage_report(self) -> dict:
        ctrl = self._controller
        with ctrl._lock:
            sid = ctrl._active_session_id
            flags = ctrl._safe_flags_snapshot_unlocked(extra_secrets=ctrl._all_persisted_redact_secrets_unlocked())
            current = chat_usage.summarize(ctrl._messages, flags, prior=ctrl._evicted_usage)
            model = chat_usage.model_key(flags)
        history = ctrl._history
        sqlite = ctrl.is_sqlite_history()
        others, settings = history.usage(sid) if sqlite and history is not None else ([], {})
        result = chat_usage.report(current, others, settings, now_utc_iso()[:10])
        try:
            storage_bytes = history.path.stat().st_size if sqlite and history is not None else None
        except OSError:
            storage_bytes = None
        return dict(result, model=model, rate=settings.get("rates", {}).get(model, {}),
                    retention=settings.get("retention", 0), storage_bytes=storage_bytes,
                    daily=settings.get("daily"), monthly=settings.get("monthly"), editable=sqlite)

    def set_rates(self, body: dict) -> tuple[int, dict]:
        ctrl = self._controller
        if not ctrl.is_sqlite_history():
            return 409, {"error": "Для тарифов требуется SQLite"}
        raw_model = body.get("model")
        if not isinstance(raw_model, str) or "/" not in raw_model or len(raw_model) > 256:
            return 400, {"error": "Укажите корректный ключ модели (provider/model)."}
        provider, model_part = raw_model.split("/", 1)
        model_clean = model_part.strip()
        if (
            provider not in VALID_PROVIDERS
            or not model_clean
            or model_clean != model_part
            or not validate_model_name(model_clean)
        ):
            return 400, {"error": "Укажите корректный ключ модели (provider/model)."}
        model = f"{provider}/{model_clean}"
        try:
            ctrl._history.save_rates(model, chat_usage.validate_rates(body))
            return 200, self.usage_report()
        except ValueError as exc:
            return 400, {"error": str(exc)}
        except HistoryError as exc:
            return 500, {"error": str(exc)}

    def set_retention(self, days: object) -> tuple[int, dict]:
        ctrl = self._controller
        if not ctrl.is_sqlite_history():
            return 409, {"error": "Для срока хранения требуется SQLite"}
        if type(days) is not int or days not in (0, 7, 30, 90, 365):
            return 400, {"error": "Некорректный срок хранения"}
        try:
            with ctrl._persist_lock:
                pre_rev = ctrl._history.revision()
                with ctrl._lock:
                    active_sid = ctrl._active_session_id
                removed = ctrl._history.set_retention(days, active_sid)
                post_rev = ctrl._history.revision()
            ctrl.apply_session_cache_update(
                pre_rev=pre_rev, post_rev=post_rev, pruned=removed
            )
            with ctrl._lock:
                return 200, {"ok": True, "removed": len(removed), "sessions": ctrl._build_sessions_snapshot_unlocked()}
        except HistoryError as exc:
            return 500, {"error": str(exc)}

    def clear_chat_history(self, confirm: object) -> tuple[int, dict]:
        ctrl = self._controller
        if confirm is not True:
            return 400, {"error": "Подтвердите удаление истории"}
        if not ctrl.is_sqlite_history():
            return 409, {"error": "Очистка базы доступна только для SQLite"}
        with ctrl._lifecycle_lock, ctrl._persist_lock, ctrl._lock:
            if ctrl._session["status"] != "stopped" or ctrl._pending_approval:
                return 409, {"error": "Перед очисткой истории остановите сессию"}
            try:
                ctrl._history.clear_history()
            except HistoryError as exc:
                return 500, {"error": str(exc)}
            vacuum_warn = getattr(ctrl._history, "last_vacuum_warning", None)
            snap = ctrl.reset_cleared_history(
                new_rev=ctrl._history.revision(), warning=vacuum_warn
            )
            res_payload: dict = {"ok": True, "state": snap}
            if vacuum_warn:
                res_payload["warning"] = vacuum_warn
            return 200, res_payload

    def search_sessions(self, query: object, *, include_snippets: object = False) -> tuple[int, dict]:
        ctrl = self._controller
        if not isinstance(query, str) or not query.strip() or len(query) > 256:
            return 400, {"error": "Укажите строку поиска от 1 до 256 символов"}
        want_snippets = bool(include_snippets)
        if not ctrl.is_sqlite_history():
            return 200, ({"ids": [], "snippets": {}} if want_snippets else {"ids": []})
        cleaned = query.strip()
        try:
            if not want_snippets:
                return 200, {"ids": ctrl._history.search(cleaned)}
            with ctrl._lock:
                secrets = ctrl._all_persisted_redact_secrets_unlocked()
            ids, snippets = ctrl._history.search_with_snippets(cleaned, secrets=secrets)
            return 200, {"ids": ids, "snippets": snippets}
        except HistoryError as exc:
            return 500, {"error": str(exc)}

    def organize_session(self, body: dict) -> tuple[int, dict]:
        ctrl = self._controller
        if not ctrl.is_sqlite_history():
            return 409, {"error": "Для организации диалогов требуется SQLite"}
        sid = validate_session_id(body.get("id"))
        fields = {key: value for key, value in body.items() if key != "id"}
        if not sid or not fields or set(fields) - {"pinned", "archived", "folder", "tags"}:
            return 400, {"error": "Некорректные параметры диалога"}
        for k, v in fields.items():
            if k in {"pinned", "archived"}:
                if not isinstance(v, bool):
                    return 400, {"error": "Ожидается логическое значение"}
            elif not isinstance(v, str) or len(v) > 120:
                return 400, {"error": "Папка и теги должны быть строками до 120 символов"}
            else:
                fields[k] = ctrl.redact_text(clean_single_line(v, max_len=120))
        with ctrl._persist_lock:
            pre_rev = ctrl._history.revision()
            try:
                if not ctrl._history.organize(sid, fields):
                    return 404, {"error": "Сохранённый диалог не найден"}
            except PinLimitReached as exc:
                return 409, {"error": str(exc)}
            except HistoryError as exc:
                return 500, {"error": str(exc)}
            post_rev = ctrl._history.revision()
        ctrl.apply_session_cache_update(
            pre_rev=pre_rev, post_rev=post_rev, label_update=(sid, fields)
        )
        with ctrl._lock:
            return 200, {"ok": True, "sessions": ctrl._build_sessions_snapshot_unlocked()}

    def branch_text(self, body: dict) -> tuple[int, dict]:
        """Save an edited transcript as a separate local chat, without sending a prompt."""
        ctrl = self._controller
        if not ctrl.is_sqlite_history():
            return 409, {"error": "Для копирования диалога требуется SQLite"}
        text = body.get("text")
        index = body.get("index")
        if not isinstance(text, str) or not text.strip() or len(text) > 32000 or type(index) is not int:
            return 400, {"error": "Укажите текст сообщения до 32 000 символов"}
        with ctrl._persist_lock:
            pre_rev = ctrl._history.revision()
            with ctrl._lock:
                if body.get("id") != ctrl._active_session_id or not 0 <= index < len(ctrl._messages):
                    return 409, {"error": "Диалог изменился. Откройте редактор заново."}
                source = ctrl._messages[:index + 1]
                if (source[-1].get("role") != "user" or source[-1].get("id") != body.get("message_id")
                        or any(m.get("role") not in {"user", "assistant"} or m.get("tool_calls")
                               or m.get("streaming") or m.get("attachment_turn") for m in source)):
                    return 400, {"error": "Копирование доступно для обычной текстовой переписки."}
                if (
                    MAX_SAVED_SESSIONS
                    and MAX_SAVED_SESSIONS > 0
                    and len(ctrl._build_sessions_snapshot_unlocked()) >= MAX_SAVED_SESSIONS
                ):
                    return 409, {"error": "Освободите место в истории перед созданием копии."}
                secrets = ctrl._all_persisted_redact_secrets_unlocked()
                flags = ctrl._safe_flags_snapshot_unlocked(extra_secrets=secrets)
                messages = [{"role": m["role"], "id": str(uuid.uuid4()), "content": str(m.get("content") or ""),
                             "copied": True} for m in source]
                messages[-1]["content"] = text.strip()
                sid = str(uuid.uuid4())
                record = {
                    "id": sid, "title": "Копия · " + clean_single_line(text, max_len=90),
                    "messages": messages, "updated_at": now_utc_iso(),
                    "flags": {k: flags[k] for k in ("model", "provider") if k in flags},
                }
                summary = build_session_summary(
                    record, active_session_id=ctrl._active_session_id, extra_secrets=secrets
                )
            try:
                ctrl._history.put(record, secrets)
            except HistoryError as exc:
                return 500, {"error": str(exc)}
            post_rev = ctrl._history.revision()
        ctrl.apply_session_cache_update(
            pre_rev=pre_rev,
            post_rev=post_rev,
            upsert_summary=(sid, summary),
            default_labels=(sid, {"pinned": False, "archived": False, "folder": "", "tags": ""}),
        )
        with ctrl._lock:
            return 200, {"ok": True, "id": sid, "sessions": ctrl._build_sessions_snapshot_unlocked()}
