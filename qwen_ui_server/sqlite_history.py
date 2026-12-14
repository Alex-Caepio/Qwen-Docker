"""Transactional local chat archive, with a one-time import of the previous JSON format."""

from __future__ import annotations

from contextlib import contextmanager, closing
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Iterator
import uuid

from .chat_usage import summarize
from .chat_history import HistoryError, JsonHistory, SAVE_ERROR
from .constants import MAX_SAVED_SESSIONS, now_utc_iso, redact_secret
from .session_store import (
    build_session_summary,
    clean_single_line,
    list_session_records,
    normalize_loaded_record,
    validate_session_id,
)

_EPOCH_MIN = datetime.min.replace(tzinfo=timezone.utc)


def _dump(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _parse_utc_dt(raw: object) -> datetime | None:
    """Parse an ISO-8601 timestamp (including Z or +00:00) into an aware UTC datetime."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    if "." in s:
        head, rest = s.split(".", 1)
        tz_idx = max(rest.find("+"), rest.find("-"))
        if tz_idx != -1:
            frac, tz = rest[:tz_idx], rest[tz_idx:]
        else:
            frac, tz = rest, ""
        if frac and frac.isdigit():
            s = f"{head}.{frac[:6]:0<6}{tz}"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_excerpt(
    messages: object,
    query: str,
    *,
    max_len: int = 150,
    secrets: tuple[str, ...] = (),
) -> str:
    """Extract a clean single-line excerpt around query from user/assistant messages."""
    if not isinstance(messages, list) or not query:
        return ""
    q_clean = " ".join(query.split())
    q_fold = query.casefold()
    q_clean_fold = q_clean.casefold()
    raw_pat = re.compile(re.escape(query), re.IGNORECASE)
    clean_pat = re.compile(re.escape(q_clean), re.IGNORECASE) if q_clean else None

    def _window_around(single: str, start: int, end: int) -> str:
        if len(single) <= max_len:
            return single
        match_len = end - start
        if match_len >= max_len - 6:
            prefix = "..." if start > 0 else ""
            avail = max(1, max_len - len(prefix) - 3)
            return prefix + single[start : start + avail].rstrip() + "..."
        inner = max(20, max_len - 6)
        left_budget = (inner - match_len) // 2
        win_start = max(0, start - left_budget)
        win_end = min(len(single), win_start + inner)
        if win_end == len(single):
            win_start = max(0, win_end - inner)
        if win_start == 0:
            win_end = min(len(single), max_len - 3)
        elif win_end == len(single):
            win_start = max(0, len(single) - (max_len - 3))
        if win_start > 0:
            sp = single.find(" ", win_start, start)
            if sp != -1 and (sp - win_start) <= 18:
                win_start = sp + 1
        if win_end < len(single):
            sp = single.rfind(" ", end, win_end)
            if sp != -1 and (win_end - sp) <= 18:
                win_end = sp
        chunk = single[win_start:win_end].strip()
        prefix = "..." if win_start > 0 else ""
        suffix = "..." if win_end < len(single) else ""
        return f"{prefix}{chunk}{suffix}"

    redacted_lines: list[str] = []
    for msg in messages:
        if not isinstance(msg, dict) or msg.get("role") not in ("user", "assistant"):
            continue
        raw_content = str(msg.get("content") or "")
        if not raw_content:
            continue
        content = redact_secret(raw_content, extra_secrets=secrets) if secrets else raw_content
        single = " ".join(content.split())
        if not single:
            continue
        redacted_lines.append(single)
        if q_fold not in content.casefold() and (not q_clean_fold or q_clean_fold not in single.casefold()):
            continue
        match = (clean_pat.search(single) if clean_pat else None) or raw_pat.search(single)
        if match is not None:
            excerpt = _window_around(single, match.start(), match.end())
        else:
            excerpt = clean_single_line(single, max_len=max_len)
        return redact_secret(excerpt, extra_secrets=secrets) if secrets else excerpt

    if redacted_lines:
        joined = " ".join(redacted_lines)
        match = (clean_pat.search(joined) if clean_pat else None) or raw_pat.search(joined)
        if match is not None:
            excerpt = _window_around(joined, match.start(), match.end())
        else:
            excerpt = clean_single_line(joined, max_len=max_len)
        return redact_secret(excerpt, extra_secrets=secrets) if secrets else excerpt
    return ""


class PinLimitReached(HistoryError):
    """Leave a slot for the latest unpinned chat."""


class SQLiteHistory:
    def __init__(self, path: Path):
        self.path = path
        self._usage_lock = threading.Lock()
        self._write_gen: int = 0
        self._usage_cache: tuple[tuple[int, int, int] | None, int, dict[str, list[dict]], dict] | None = None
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

    def _invalidate_usage_cache(self) -> None:
        with self._usage_lock:
            self._write_gen += 1
            self._usage_cache = None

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

    def revision(self) -> tuple[int, int, int] | None:
        try:
            if self.path.is_symlink() or self.path.parent.is_symlink():
                return None
            st = self.path.stat()
            with self.path.open("rb") as fh:
                fh.seek(24)
                hdr = fh.read(4)
            chg = int.from_bytes(hdr, "big") if len(hdr) == 4 else 0
            return (st.st_mtime_ns, st.st_size, chg)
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
        try:
            with self._connection(write=True) as db:
                self._put(db, record, secrets)
        finally:
            self._invalidate_usage_cache()

    def delete(self, sid: str) -> bool:
        try:
            with self._connection(write=True) as db:
                return db.execute("DELETE FROM sessions WHERE id=?", (sid,)).rowcount == 1
        finally:
            self._invalidate_usage_cache()

    def commit(
        self, state: dict, records: list[dict], secrets: tuple[str, ...], deleted: set[str]
    ) -> list[str]:
        try:
            with self._connection(write=True) as db:
                for record in records:
                    self._put(db, record, secrets)
                db.execute("INSERT OR REPLACE INTO ui_state VALUES (1, ?)", (_dump(state),))
                db.executemany("DELETE FROM sessions WHERE id=?", [(sid,) for sid in deleted])
                return self._prune(db, state["active_session_id"])
        finally:
            self._invalidate_usage_cache()

    @staticmethod
    def _prune(db: sqlite3.Connection, active: str) -> list[str]:
        row = db.execute("SELECT value FROM preferences WHERE key='retention'").fetchone()
        days = int(row[0]) if row else 0
        cap = MAX_SAVED_SESSIONS if (MAX_SAVED_SESSIONS and MAX_SAVED_SESSIONS > 0) else 0
        if days <= 0 and cap <= 0:
            return []
        cutoff_dt = (datetime.now(timezone.utc) - timedelta(days=days)) if days > 0 else None
        rows = db.execute("SELECT id,updated,pinned,rowid FROM sessions ORDER BY updated DESC,rowid DESC").fetchall()
        if cap > 0:
            rows.sort(
                key=lambda r: (_parse_utc_dt(r[1]) or _EPOCH_MIN, r[3]),
                reverse=True,
            )
        excess = max(0, len(rows) - cap) if cap > 0 else 0
        remove = []
        for sid, updated, pinned, _rowid in reversed(rows):
            if sid == active or pinned:
                continue
            over_cap = len(remove) < excess
            expired = False
            if cutoff_dt is not None:
                updated_dt = _parse_utc_dt(updated)
                expired = updated_dt is None or updated_dt < cutoff_dt
            if over_cap or expired:
                remove.append(sid)
        if remove:
            db.executemany("DELETE FROM sessions WHERE id=?", [(sid,) for sid in remove])
        return remove

    def search(self, query: str) -> list[str]:
        q_fold = query.casefold()
        with self._connection() as db:
            return [
                row[0]
                for row in db.execute(
                    "SELECT b.id FROM bodies b JOIN sessions s ON s.id = b.id "
                    "WHERE instr(b.search_text,?) > 0 ORDER BY s.updated DESC, b.id DESC",
                    (q_fold,),
                )
            ]

    def search_with_snippets(
        self,
        query: str,
        *,
        max_snippets: int = 150,
        secrets: tuple[str, ...] = (),
    ) -> tuple[list[str], dict[str, str]]:
        q_fold = query.casefold()
        snippets: dict[str, str] = {}
        with self._connection() as db:
            ids = [
                row[0]
                for row in db.execute(
                    "SELECT b.id FROM bodies b JOIN sessions s ON s.id = b.id "
                    "WHERE instr(b.search_text,?) > 0 ORDER BY s.updated DESC, b.id DESC",
                    (q_fold,),
                )
            ]
            if ids and max_snippets > 0:
                for sid, raw_payload in db.execute(
                    "SELECT b.id, b.payload FROM bodies b JOIN sessions s ON s.id = b.id "
                    "WHERE instr(b.search_text,?) > 0 ORDER BY s.updated DESC, b.id DESC LIMIT ?",
                    (q_fold, max_snippets),
                ):
                    try:
                        record = json.loads(raw_payload)
                    except (ValueError, TypeError):
                        continue
                    excerpt = _extract_excerpt(record.get("messages"), query, max_len=150, secrets=secrets)
                    if excerpt:
                        snippets[sid] = excerpt
        return ids, snippets

    def organize(self, sid: str, fields: dict) -> bool:
        try:
            with self._connection(write=True) as db:
                if fields.get("pinned") and MAX_SAVED_SESSIONS and MAX_SAVED_SESSIONS > 0:
                    pins = db.execute("SELECT COUNT(*) FROM sessions WHERE pinned=1 AND id<>?", (sid,)).fetchone()[0]
                    if pins >= MAX_SAVED_SESSIONS - 1:
                        raise PinLimitReached(f"Можно закрепить до {MAX_SAVED_SESSIONS - 1} диалогов. Открепите один из них.")
                return db.execute("""UPDATE sessions SET pinned=coalesce(?,pinned), archived=coalesce(?,archived),
                                  folder=coalesce(?,folder), tags=coalesce(?,tags) WHERE id=?""",
                                  (fields.get("pinned"), fields.get("archived"), fields.get("folder"),
                                   fields.get("tags"), sid)).rowcount == 1
        finally:
            self._invalidate_usage_cache()

    def usage(self, active: str) -> tuple[list[dict], dict]:
        sig_before = self.revision()
        with self._usage_lock:
            gen_before = self._write_gen
            cached = self._usage_cache
            if (
                cached is not None
                and sig_before is not None
                and cached[0] == sig_before
                and cached[1] == gen_before
            ):
                _, _, by_sid, settings = cached
                prior = [dict(row) for sid, rows in by_sid.items() if sid != active for row in rows]
                return prior, copy.deepcopy(settings)

        with self._connection() as db:
            by_sid_fresh = {
                sid: json.loads(raw)
                for sid, raw in db.execute("SELECT id, usage FROM sessions")
            }
            settings_fresh = {
                k: json.loads(v)
                for k, v in db.execute("SELECT key,value FROM preferences")
            }
        sig_after = self.revision()
        with self._usage_lock:
            if sig_after is not None and sig_after == sig_before and self._write_gen == gen_before:
                self._usage_cache = (sig_after, gen_before, by_sid_fresh, settings_fresh)
        prior = [dict(row) for sid, rows in by_sid_fresh.items() if sid != active for row in rows]
        return prior, copy.deepcopy(settings_fresh)

    def save_rates(self, model: str, values: dict) -> None:
        try:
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
        finally:
            self._invalidate_usage_cache()

    def set_retention(self, days: int, active: str) -> list[str]:
        try:
            with self._connection(write=True) as db:
                db.execute("INSERT OR REPLACE INTO preferences VALUES('retention',?)", (str(days),))
                return self._prune(db, active)
        finally:
            self._invalidate_usage_cache()

    def clear_history(self) -> None:
        try:
            with self._connection(write=True) as db:
                db.execute("DELETE FROM sessions")
                db.execute("DELETE FROM ui_state")
            with self._connection(write=False) as db:
                db.isolation_level = None
                db.execute("VACUUM")
        finally:
            self._invalidate_usage_cache()
