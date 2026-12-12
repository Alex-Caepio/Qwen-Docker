"""Disk storage for local chat history. Callers serialize writes with the persistence lock."""

from __future__ import annotations

import json
from pathlib import Path

from .session_store import (
    atomic_write_json,
    delete_session_record,
    list_session_summaries,
    load_session_record,
    prune_old_sessions,
    resolve_session_path,
    save_session_record,
)


class HistoryError(Exception):
    """The requested change could not be durably committed."""


SAVE_ERROR = "Не удалось записать историю. Проверьте свободное место и права доступа, затем повторите сохранение."


class JsonHistory:
    """Compatibility backend for explicitly configured JSON state files."""

    def __init__(self, path: Path):
        self.path = path
        self.directory = path.parent / "sessions"

    def read_state(self) -> dict:
        if self.path.is_symlink():
            raise HistoryError("Файл состояния UI является символической ссылкой и проигнорирован")
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise HistoryError("Некорректный формат файла состояния UI")
        return data

    def revision(self) -> int | None:
        try:
            if not self.directory.is_symlink():
                return self.directory.stat().st_mtime_ns
        except OSError:
            pass
        return None

    def summaries(self) -> list[dict]:
        return list_session_summaries(self.directory, active_session_id="")

    def get(self, sid: str, secrets: tuple[str, ...] = ()) -> dict | None:
        return load_session_record(self.directory, sid, extra_secrets=secrets)

    def put(self, record: dict, secrets: tuple[str, ...]) -> None:
        if not save_session_record(self.directory, record, extra_secrets=secrets):
            raise HistoryError(SAVE_ERROR)

    def delete(self, sid: str) -> bool:
        target = resolve_session_path(self.directory, sid)
        if target is None:
            raise HistoryError("Не удалось открыть хранилище сессий.")
        try:
            target.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise HistoryError("Не удалось открыть файл сессии.") from exc
        if not delete_session_record(self.directory, sid):
            raise HistoryError("Не удалось удалить сессию с диска.")
        return True

    def commit(
        self, state: dict, records: list[dict], secrets: tuple[str, ...], deleted: set[str]
    ) -> list[str]:
        # Keep the last UI snapshot intact if the archive cannot be written.
        for record in records:
            self.put(record, secrets)
        if not atomic_write_json(self.path, state, tmp_prefix=".ui_state."):
            raise HistoryError(SAVE_ERROR)
        for sid in deleted:
            self.delete(sid)
        if records:
            return prune_old_sessions(self.directory, active_session_id=state["active_session_id"])
        return []
