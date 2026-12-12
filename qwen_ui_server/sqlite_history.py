"""Transactional local chat archive, with a one-time import of the previous JSON format."""

from __future__ import annotations

from contextlib import contextmanager, closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Iterator
import uuid

from .chat_usage import summarize
from .chat_history import HistoryError, JsonHistory, SAVE_ERROR
from .constants import MAX_SAVED_SESSIONS, now_utc_iso
from .session_store import (
    build_session_summary,
    list_session_records,
    normalize_loaded_record,
    validate_session_id,
)


def _dump(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


class PinLimitReached(HistoryError):
    """Leave a slot for the latest unpinned chat."""


class SQLiteHistory:
    def __init__(self, path: Path):
        self.path = path
        try:
            if path.parent.is_symlink() or path.is_symlink():
                raise HistoryError("Нельзя открыть базу истории по символической ссылке.")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not path.exists():
                path.touch(mode=0o600, exist_ok=False)
            if not path.is_file():
                raise HistoryError("Укажите файл базы истории.")
            with self._connection(write=True) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                        raise HistoryError("Указанный файл уже содержит другую базу данных.")
                    self._create(db)
                    if path.name == "ui_state.sqlite3":
                        self._import_json(db)
                    db.execute("PRAGMA user_version = 1")
                elif version != 1 or db.execute("PRAGMA application_id").fetchone()[0] != 0x5157454E:
                    raise HistoryError("Неизвестный формат базы истории.")
            path.chmod(0o600)
        except (OSError, ValueError, TypeError) as exc:
            raise HistoryError("Не удалось открыть хранилище истории.") from exc

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            if self.path.is_symlink() or self.path.parent.is_symlink():
                raise HistoryError("Хранилище истории недоступно.")
            uri = self.path.absolute().as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
                db.execute("PRAGMA foreign_keys=ON")
                if write:
                    db.execute("BEGIN IMMEDIATE")
                yield db
                if write:
                    db.commit()
        except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
            raise HistoryError(SAVE_ERROR if write else "Не удалось прочитать историю.") from exc

    @staticmethod
    def _create(db: sqlite3.Connection) -> None:
        db.execute("PRAGMA application_id = 0x5157454E")
        db.execute("CREATE TABLE ui_state(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
        db.execute("""CREATE TABLE sessions(
            id TEXT PRIMARY KEY, updated TEXT NOT NULL, summary TEXT NOT NULL, usage TEXT NOT NULL,
            pinned INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0,
            folder TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '')""")
        db.execute("CREATE INDEX sessions_updated ON sessions(updated DESC, id DESC)")
        db.execute("""CREATE TABLE bodies(
            id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
            payload TEXT NOT NULL, search_text TEXT NOT NULL)""")
        db.execute("CREATE TABLE preferences(key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    def _import_json(self, db: sqlite3.Connection) -> None:
        legacy = JsonHistory(self.path.with_suffix(".json"))
        state = legacy.read_state()
        for rec in list_session_records(legacy.directory):
            self._put(db, rec, ())
        if not state:
            return
        sid = validate_session_id(state.get("active_session_id")) or str(uuid.uuid4())
        record = normalize_loaded_record(sid, {
            **state,
            "id": sid,
            "title": state.get("active_session_title"),
            "created_at": state.get("active_session_created_at"),
            "updated_at": state.get("saved_at") or now_utc_iso(),
        })
        if record is None:
            raise HistoryError("Не удалось перенести активный диалог.")
        safe = {k: record[k] for k in ("flags", "messages", "llm_history", "logs", "history_bytes", "session_state")}
        safe.update(version=1, active_session_id=sid, active_session_created_at=record["created_at"],
                    active_session_title=record["title"] if record["messages"] else "", saved_at=record["updated_at"])
        if record["messages"] or record["llm_history"]:
            self._put(db, record, ())
        db.execute("INSERT INTO ui_state VALUES (1, ?)", (_dump(safe),))

    def revision(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    def read_state(self) -> dict:
        with self._connection() as db:
            row = db.execute("SELECT payload FROM ui_state WHERE id=1").fetchone()
            return json.loads(row[0]) if row else {}

    def summaries(self) -> list[dict]:
        with self._connection() as db:
            return [
                dict(json.loads(summary), pinned=bool(pin), archived=bool(archive), folder=folder, tags=tags)
                for summary, pin, archive, folder, tags in db.execute(
                    "SELECT summary,pinned,archived,folder,tags FROM sessions ORDER BY updated DESC,id DESC"
                )
            ]

    def get(self, sid: str, secrets: tuple[str, ...] = ()) -> dict | None:
        with self._connection() as db:
            row = db.execute("SELECT payload FROM bodies WHERE id=?", (sid,)).fetchone()
            return normalize_loaded_record(sid, json.loads(row[0]), extra_secrets=secrets) if row else None

    @staticmethod
    def _put(db: sqlite3.Connection, record: dict, secrets: tuple[str, ...]) -> None:
        sid = validate_session_id(record.get("id"))
        if not sid:
            raise HistoryError(SAVE_ERROR)
        safe = normalize_loaded_record(sid, record, extra_secrets=secrets)
        if not safe:
            raise HistoryError(SAVE_ERROR)
        summary = build_session_summary(safe, active_session_id="", extra_secrets=secrets)
        text = "\n".join(
            str(m.get("content") or "") for m in safe["messages"] if m.get("role") in ("user", "assistant")
        ).casefold()
        usage = summarize(safe["messages"], safe["flags"])
        db.execute("""INSERT INTO sessions(id,updated,summary,usage) VALUES(?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,summary=excluded.summary,
                   usage=excluded.usage""", (sid, safe["updated_at"], _dump(summary), _dump(usage)))
        db.execute("INSERT OR REPLACE INTO bodies VALUES(?,?,?)", (sid, _dump(safe), text))

    def put(self, record: dict, secrets: tuple[str, ...]) -> None:
        with self._connection(write=True) as db:
            self._put(db, record, secrets)

    def delete(self, sid: str) -> bool:
        with self._connection(write=True) as db:
            return db.execute("DELETE FROM sessions WHERE id=?", (sid,)).rowcount == 1

    def commit(
        self, state: dict, records: list[dict], secrets: tuple[str, ...], deleted: set[str]
    ) -> list[str]:
        with self._connection(write=True) as db:
            for record in records:
                self._put(db, record, secrets)
            db.execute("INSERT OR REPLACE INTO ui_state VALUES (1, ?)", (_dump(state),))
            db.executemany("DELETE FROM sessions WHERE id=?", [(sid,) for sid in deleted])
            return self._prune(db, state["active_session_id"])

    @staticmethod
    def _prune(db: sqlite3.Connection, active: str) -> list[str]:
        row = db.execute("SELECT value FROM preferences WHERE key='retention'").fetchone()
        days = int(row[0]) if row else 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat() if days else ""
        rows = db.execute("SELECT id,updated,pinned FROM sessions ORDER BY updated DESC,rowid DESC").fetchall()
        excess = len(rows) - MAX_SAVED_SESSIONS
        remove = []
        for sid, updated, pinned in reversed(rows):
            if sid != active and not pinned and (len(remove) < excess or updated < cutoff):
                remove.append(sid)
        db.executemany("DELETE FROM sessions WHERE id=?", [(sid,) for sid in remove])
        return remove

    def search(self, query: str) -> list[str]:
        with self._connection() as db:
            return [row[0] for row in db.execute("SELECT id FROM bodies WHERE instr(search_text,?) > 0",
                                                 (query.casefold(),))]

    def organize(self, sid: str, fields: dict) -> bool:
        with self._connection(write=True) as db:
            if fields.get("pinned"):
                pins = db.execute("SELECT COUNT(*) FROM sessions WHERE pinned=1 AND id<>?", (sid,)).fetchone()[0]
                if pins >= MAX_SAVED_SESSIONS - 1:
                    raise PinLimitReached(f"Можно закрепить до {MAX_SAVED_SESSIONS - 1} диалогов. Открепите один из них.")
            return db.execute("""UPDATE sessions SET pinned=coalesce(?,pinned), archived=coalesce(?,archived),
                              folder=coalesce(?,folder), tags=coalesce(?,tags) WHERE id=?""",
                              (fields.get("pinned"), fields.get("archived"), fields.get("folder"),
                               fields.get("tags"), sid)).rowcount == 1

    def usage(self, active: str) -> tuple[list[dict], dict]:
        with self._connection() as db:
            prior = [row for (raw,) in db.execute("SELECT usage FROM sessions WHERE id<>?", (active,))
                     for row in json.loads(raw)]
            settings = {k: json.loads(v) for k, v in db.execute("SELECT key,value FROM preferences")}
            return prior, settings

    def save_rates(self, model: str, values: dict) -> None:
        with self._connection(write=True) as db:
            row = db.execute("SELECT value FROM preferences WHERE key='rates'").fetchone()
            rates = json.loads(row[0]) if row else {}
            if values["input"] is None:
                rates.pop(model, None)
            else:
                rates[model] = {k: values[k] for k in ("input", "output", "cached")}
            db.executemany("INSERT OR REPLACE INTO preferences VALUES (?,?)",
                           [("rates", _dump(rates)), ("daily", _dump(values["daily"])),
                            ("monthly", _dump(values["monthly"]))])

    def set_retention(self, days: int, active: str) -> list[str]:
        with self._connection(write=True) as db:
            db.execute("INSERT OR REPLACE INTO preferences VALUES('retention',?)", (str(days),))
            return self._prune(db, active)

    def clear_history(self) -> None:
        with self._connection(write=True) as db:
            db.execute("DELETE FROM sessions")
            db.execute("DELETE FROM ui_state")
