"""Transactional local chat archive, with a one-time import of the previous JSON format."""

from __future__ import annotations

from contextlib import contextmanager, closing
import copy
from datetime import datetime, timedelta, timezone
import json
import os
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
    extra_fields: tuple[str, ...] = (),
) -> str:
    """Extract a clean single-line excerpt around query from messages, tool outputs, or metadata."""
    if not query:
        return ""
    msg_list = messages if isinstance(messages, list) else []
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

    def _match_excerpt(raw_text: str) -> str | None:
        content = redact_secret(raw_text, extra_secrets=secrets) if secrets else raw_text
        single = " ".join(content.split())
        if not single:
            return None
        if q_fold not in content.casefold() and (not q_clean_fold or q_clean_fold not in single.casefold()):
            return None
        match = (clean_pat.search(single) if clean_pat else None) or raw_pat.search(single)
        if match is not None:
            excerpt = _window_around(single, match.start(), match.end())
        else:
            excerpt = clean_single_line(single, max_len=max_len)
        return redact_secret(excerpt, extra_secrets=secrets) if secrets else excerpt

    redacted_lines: list[str] = []
    for msg in msg_list:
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
        hit = _match_excerpt(raw_content)
        if hit:
            return hit

    for msg in msg_list:
        if not isinstance(msg, dict) or msg.get("role") != "tool":
            continue
        tool_body = str(msg.get("content") or "")
        tool_name = str(msg.get("name") or "")
        combined = f"{tool_name}: {tool_body}" if (tool_name and tool_body) else (tool_body or tool_name)
        hit = _match_excerpt(combined)
        if hit:
            return hit

    for meta_val in extra_fields:
        if isinstance(meta_val, str) and meta_val:
            hit = _match_excerpt(meta_val)
            if hit:
                return hit

    if redacted_lines:
        joined = " ".join(redacted_lines)
        match = (clean_pat.search(joined) if clean_pat else None) or raw_pat.search(joined)
        if match is not None:
            excerpt = _window_around(joined, match.start(), match.end())
        else:
            excerpt = clean_single_line(joined, max_len=max_len)
        return redact_secret(excerpt, extra_secrets=secrets) if secrets else excerpt
    return ""


def _build_session_index_fields(
    record: dict,
    *,
    title: str,
    folder: str,
    tags: str,
) -> tuple[str, str, str, str, str, str]:
    msgs = record.get("messages") if isinstance(record.get("messages"), list) else []
    msg_parts: list[str] = []
    tool_parts: list[str] = []
    for m in msgs:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        content = str(m.get("content") or "")
        if role in ("user", "assistant"):
            if content:
                msg_parts.append(content)
        elif role == "tool":
            tname = str(m.get("name") or "")
            if tname:
                tool_parts.append(tname)
            if content:
                tool_parts.append(content)
    messages_text = "\n".join(msg_parts)
    tool_text = "\n".join(tool_parts)
    search_text = "\n".join(
        p for p in (title, folder, tags, messages_text, tool_text) if p
    ).casefold()
    return title, folder, tags, messages_text, tool_text, search_text


class PinLimitReached(HistoryError):
    """Leave a slot for the latest unpinned chat."""


class SQLiteHistory:
    def __init__(self, path: Path):
        self.path = path
        self._usage_lock = threading.Lock()
        self._write_gen: int = 0
        self._usage_cache: tuple[tuple[int, ...] | None, int, dict[str, list[dict]], dict] | None = None
        self.init_warnings: list[str] = []
        self.last_vacuum_warning: str | None = None
        self._fts_mode: str = "none"
        try:
            if self._has_symlink():
                raise HistoryError("Нельзя открыть базу истории по символической ссылке.")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not path.exists():
                path.touch(mode=0o600, exist_ok=False)
            if not path.is_file():
                raise HistoryError("Укажите файл базы истории.")
            with self._connection(write=False) as db:
                db.execute("PRAGMA journal_mode=WAL")
            with self._connection(write=True) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                        raise HistoryError("Указанный файл уже содержит другую базу данных.")
                    self._create(db)
                    self._fts_mode = self._ensure_fts_table(db)
                    if path.name == "ui_state.sqlite3":
                        self._import_json(db)
                    db.execute("PRAGMA user_version = 2")
                elif version in (1, 2) and db.execute("PRAGMA application_id").fetchone()[0] == 0x5157454E:
                    self._restore_search_index(db, version)
                    if version == 1:
                        db.execute("PRAGMA user_version = 2")
                else:
                    raise HistoryError("Неизвестный формат базы истории.")
            self._enforce_private_permissions()
        except (OSError, ValueError, TypeError) as exc:
            raise HistoryError("Не удалось открыть хранилище истории.") from exc

    @staticmethod
    def _detect_fts_mode(db: sqlite3.Connection) -> str:
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='sessions_fts'"
        ).fetchone()
        if not row or not isinstance(row[0], str):
            return "none"
        return "trigram" if "trigram" in row[0].lower() else "unicode61"

    @classmethod
    def _ensure_fts_table(cls, db: sqlite3.Connection) -> str:
        existing = cls._detect_fts_mode(db)
        if existing != "none":
            return existing
        for mode, tok_clause in (("trigram", ", tokenize='trigram'"), ("unicode61", ", tokenize='unicode61'")):
            try:
                db.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS sessions_fts USING fts5("
                    f"id UNINDEXED, title, folder, tags, messages_text, tool_text{tok_clause})"
                )
                return mode
            except sqlite3.OperationalError:
                continue
        return "none"

    def _restore_search_index(self, db: sqlite3.Connection, version: int) -> None:
        self._fts_mode = self._ensure_fts_table(db)
        rebuild = version == 1
        if self._fts_mode != "none":
            # A v2 archive can have a newly created or only partially populated index.
            try:
                indexed = db.execute("SELECT count(*) FROM sessions_fts").fetchone()[0]
            except sqlite3.OperationalError as exc:
                if not str(exc).lower().startswith(("no such module:", "no such tokenizer:")):
                    raise
                # Another build can still update the same number of chats without FTS5.
                self._fts_mode = "none"
                db.execute("INSERT OR REPLACE INTO preferences VALUES('fts_rebuild_pending', '1')")
            else:
                rebuild = rebuild or indexed != db.execute("SELECT count(*) FROM bodies").fetchone()[0]
                rebuild = rebuild or db.execute(
                    "SELECT 1 FROM preferences WHERE key='fts_rebuild_pending'"
                ).fetchone() is not None
        if rebuild:
            self._backfill_fts(db)
            if self._fts_mode != "none":
                db.execute("DELETE FROM preferences WHERE key='fts_rebuild_pending'")

    def _backfill_fts(self, db: sqlite3.Connection) -> None:
        if self._fts_mode != "none":
            # Rebuild in the caller's transaction without scanning the unindexed id for each session.
            db.execute("DELETE FROM sessions_fts")
        rows = db.execute(
            "SELECT s.id, s.summary, s.folder, s.tags, b.payload "
            "FROM sessions s JOIN bodies b ON b.id = s.id"
        ).fetchall()
        for sid, raw_sum, folder, tags, raw_body in rows:
            try:
                summary = json.loads(raw_sum) if raw_sum else {}
                record = json.loads(raw_body) if raw_body else {}
            except (ValueError, TypeError):
                continue
            title = str(summary.get("title") or record.get("title") or "")
            t, fld, tg, mtxt, ttxt, stxt = _build_session_index_fields(
                record, title=title, folder=str(folder or ""), tags=str(tags or "")
            )
            db.execute("UPDATE bodies SET search_text=? WHERE id=?", (stxt, sid))
            if self._fts_mode != "none":
                db.execute(
                    "INSERT INTO sessions_fts(id, title, folder, tags, messages_text, tool_text) VALUES (?,?,?,?,?,?)",
                    (sid, t, fld, tg, mtxt, ttxt),
                )

    def _sidecar_paths(self) -> tuple[Path, Path]:
        return (
            self.path.with_name(self.path.name + "-wal"),
            self.path.with_name(self.path.name + "-shm"),
        )

    def _has_symlink(self) -> bool:
        if self.path.parent.is_symlink() or self.path.is_symlink():
            return True
        return any(side.is_symlink() for side in self._sidecar_paths())

    def _enforce_private_permissions(self) -> None:
        self.path.chmod(0o600)
        for side in self._sidecar_paths():
            if side.exists() and not side.is_symlink():
                side.chmod(0o600)

    def _invalidate_usage_cache(self) -> None:
        with self._usage_lock:
            self._write_gen += 1
            self._usage_cache = None

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            if self._has_symlink():
                raise HistoryError("Хранилище истории недоступно.")
            uri = self.path.absolute().as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=NORMAL")
                db.execute("PRAGMA wal_autocheckpoint=10")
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
        try:
            state = legacy.read_state()
        except (HistoryError, OSError, UnicodeDecodeError, ValueError, TypeError):
            state = {}
            self.init_warnings.append(
                "Повреждённый файл ui_state.json пропущен при переносе в SQLite."
            )
        try:
            legacy_records = list_session_records(legacy.directory, preserve_missing_updated_at=True)
        except (HistoryError, OSError, UnicodeDecodeError, ValueError, TypeError):
            legacy_records = []
            self.init_warnings.append(
                "Не удалось прочитать каталог прежних JSON-сессий при переносе в SQLite."
            )
        sid = validate_session_id(state.get("active_session_id")) or str(uuid.uuid4())
        archive = None
        for rec in legacy_records:
            try:
                self._put(db, rec, ())
                if rec["id"] == sid:
                    archive = rec
            except (HistoryError, ValueError, TypeError):
                self.init_warnings.append(
                    "Некорректная прежняя JSON-сессия пропущена при переносе в SQLite."
                )
        if not state:
            return
        try:
            record = normalize_loaded_record(sid, {
                **state,
                "id": sid,
                "title": state.get("active_session_title"),
                "created_at": state.get("active_session_created_at"),
                "updated_at": state.get("saved_at") or now_utc_iso(),
            })
        except (ValueError, TypeError):
            record = None
        if record is None:
            self.init_warnings.append(
                "Некорректное активное состояние в ui_state.json пропущено при переносе."
            )
            return
        if archive is not None:
            record = self._resolve_import_conflict(db, record, archive, state.get("saved_at"))
        safe = {k: record[k] for k in (
            "flags", "messages", "evicted_usage", "llm_history", "logs", "history_bytes", "session_state"
        )}
        safe.update(version=1, active_session_id=sid, active_session_created_at=record["created_at"],
                    active_session_title=record["title"] if record["messages"] else "",
                    saved_at=record["updated_at"] or record["created_at"])
        if record is not archive and (record["messages"] or record["llm_history"]):
            self._put(db, record, ())
        db.execute("INSERT INTO ui_state VALUES (1, ?)", (_dump(safe),))

    def _resolve_import_conflict(
        self, db: sqlite3.Connection, snapshot: dict, archive: dict, saved_at: object
    ) -> dict:
        """The JSON backend writes the archive first. Its UI snapshot may be stale."""
        if not snapshot["messages"] and not snapshot["llm_history"]:
            return archive
        if not archive["messages"] and not archive["llm_history"]:
            return snapshot
        state_time = _parse_utc_dt(saved_at)
        archive_time = _parse_utc_dt(archive["updated_at"])
        if state_time and archive_time and state_time != archive_time:
            return archive if archive_time > state_time else snapshot
        if all(snapshot[key] == archive[key] for key in ("messages", "llm_history", "evicted_usage")):
            return snapshot

        # If timestamps cannot decide, keep the longer transcript active. As with
        # a manual branch, the recovery copy must not charge for shared turns.
        active, other = snapshot, archive
        if len(archive["messages"]) > len(snapshot["messages"]):
            active, other = archive, snapshot
        self._put(db, {
            **other,
            "id": str(uuid.uuid4()),
            "title": f"Копия при переносе · {other['title']}",
            "messages": [dict(msg, copied=True) for msg in other["messages"]],
            "evicted_usage": [],
        }, ())
        self.init_warnings.append(
            "Даты двух версий диалога совпадают или неизвестны. Вторая версия сохранена как копия без повторного учёта расходов."
        )
        return active

    def revision(self) -> tuple[int, ...] | None:
        try:
            if self._has_symlink():
                return None
            st = self.path.stat()
            with self.path.open("rb") as fh:
                fh.seek(24)
                hdr = fh.read(4)
            chg = int.from_bytes(hdr, "big") if len(hdr) == 4 else 0
            wal = self._sidecar_paths()[0]
            try:
                wal_st = wal.stat()
                wal_mtime = wal_st.st_mtime_ns
                wal_size = wal_st.st_size
            except FileNotFoundError:
                wal_mtime = 0
                wal_size = 0
            return (st.st_mtime_ns, st.st_size, chg, wal_mtime, wal_size)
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

    def _put_row(self, db: sqlite3.Connection, record: dict, secrets: tuple[str, ...]) -> None:
        sid = validate_session_id(record.get("id"))
        if not sid:
            raise HistoryError(SAVE_ERROR)
        safe = normalize_loaded_record(sid, record, extra_secrets=secrets)
        if not safe:
            raise HistoryError(SAVE_ERROR)
        summary = build_session_summary(safe, active_session_id="", extra_secrets=secrets)
        existing_meta = db.execute(
            "SELECT folder, tags FROM sessions WHERE id=?", (sid,)
        ).fetchone()
        folder = str(existing_meta[0] or "") if existing_meta else ""
        tags = str(existing_meta[1] or "") if existing_meta else ""
        title_text = str(summary.get("title") or "")
        t, fld, tg, mtxt, ttxt, stxt = _build_session_index_fields(
            safe, title=title_text, folder=folder, tags=tags
        )
        usage = summarize(safe["messages"], safe["flags"], prior=safe["evicted_usage"])
        db.execute("""INSERT INTO sessions(id,updated,summary,usage) VALUES(?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,summary=excluded.summary,
                   usage=excluded.usage""", (sid, safe["updated_at"], _dump(summary), _dump(usage)))
        db.execute("INSERT OR REPLACE INTO bodies VALUES(?,?,?)", (sid, _dump(safe), stxt))
        if self._fts_mode != "none":
            db.execute("DELETE FROM sessions_fts WHERE id=?", (sid,))
            db.execute(
                "INSERT INTO sessions_fts(id, title, folder, tags, messages_text, tool_text) VALUES (?,?,?,?,?,?)",
                (sid, t, fld, tg, mtxt, ttxt),
            )

    def _put(self, db: sqlite3.Connection, record: dict, secrets: tuple[str, ...]) -> None:
        self._put_row(db, record, secrets)

    def put(self, record: dict, secrets: tuple[str, ...]) -> None:
        try:
            with self._connection(write=True) as db:
                self._put_row(db, record, secrets)
        finally:
            self._invalidate_usage_cache()

    def delete(self, sid: str) -> bool:
        try:
            with self._connection(write=True) as db:
                removed = db.execute("DELETE FROM sessions WHERE id=?", (sid,)).rowcount == 1
                if removed and self._fts_mode != "none":
                    db.execute("DELETE FROM sessions_fts WHERE id=?", (sid,))
                return removed
        finally:
            self._invalidate_usage_cache()

    def commit(
        self, state: dict, records: list[dict], secrets: tuple[str, ...], deleted: set[str]
    ) -> list[str]:
        try:
            with self._connection(write=True) as db:
                for record in records:
                    self._put_row(db, record, secrets)
                db.execute("INSERT OR REPLACE INTO ui_state VALUES (1, ?)", (_dump(state),))
                if deleted:
                    del_rows = [(sid,) for sid in deleted]
                    db.executemany("DELETE FROM sessions WHERE id=?", del_rows)
                    if self._fts_mode != "none":
                        db.executemany("DELETE FROM sessions_fts WHERE id=?", del_rows)
                return self._prune(db, state["active_session_id"], fts_enabled=(self._fts_mode != "none"))
        finally:
            self._invalidate_usage_cache()

    @staticmethod
    def _prune(
        db: sqlite3.Connection, active: str, *, fts_enabled: bool
    ) -> list[str]:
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
            rm_rows = [(sid,) for sid in remove]
            db.executemany("DELETE FROM sessions WHERE id=?", rm_rows)
            if fts_enabled:
                db.executemany("DELETE FROM sessions_fts WHERE id=?", rm_rows)
        return remove

    def _search_sql(self, query: str) -> tuple[str, tuple[str, ...]]:
        q_clean = query.strip()
        q_fold = query.casefold()
        if self._fts_mode == "trigram" and len(q_clean) >= 3:
            fts_expr = '"' + q_clean.replace('"', '""') + '"'
            return (
                "FROM sessions_fts f JOIN sessions s ON s.id = f.id JOIN bodies b ON b.id = s.id "
                "WHERE sessions_fts MATCH ? AND instr(b.search_text, ?) > 0 "
                "ORDER BY s.updated DESC, b.id DESC",
                (fts_expr, q_fold),
            )
        if self._fts_mode == "unicode61":
            tokens = re.findall(r"[0-9A-Za-zА-Яа-яЁё_]+", q_clean)
            if tokens and all(len(tok) >= 1 for tok in tokens) and q_clean.startswith(tokens[0]):
                fts_expr = " ".join('"' + tok.replace('"', '""') + '"*' for tok in tokens)
                return (
                    "FROM sessions_fts f JOIN sessions s ON s.id = f.id JOIN bodies b ON b.id = s.id "
                    "WHERE sessions_fts MATCH ? AND instr(b.search_text, ?) > 0 "
                    "ORDER BY s.updated DESC, b.id DESC",
                    (fts_expr, q_fold),
                )
        return (
            "FROM bodies b JOIN sessions s ON s.id = b.id "
            "WHERE instr(b.search_text, ?) > 0 ORDER BY s.updated DESC, b.id DESC",
            (q_fold,),
        )

    def search(self, query: str) -> list[str]:
        if not query or not query.strip():
            return []
        clause, params = self._search_sql(query)
        with self._connection() as db:
            return [row[0] for row in db.execute(f"SELECT b.id {clause}", params)]

    def search_with_snippets(
        self,
        query: str,
        *,
        max_snippets: int = 150,
        secrets: tuple[str, ...] = (),
    ) -> tuple[list[str], dict[str, str]]:
        if not query or not query.strip():
            return [], {}
        clause, params = self._search_sql(query)
        snippets: dict[str, str] = {}
        with self._connection() as db:
            ids = [row[0] for row in db.execute(f"SELECT b.id {clause}", params)]
            if ids and max_snippets > 0:
                for sid, raw_payload, raw_sum, folder, tags in db.execute(
                    f"SELECT b.id, b.payload, s.summary, s.folder, s.tags {clause} LIMIT ?",
                    (*params, max_snippets),
                ):
                    try:
                        record = json.loads(raw_payload)
                    except (ValueError, TypeError):
                        continue
                    try:
                        summary = json.loads(raw_sum) if raw_sum else {}
                    except (ValueError, TypeError):
                        summary = {}
                    title = str(summary.get("title") or record.get("title") or "")
                    excerpt = _extract_excerpt(
                        record.get("messages"),
                        query,
                        max_len=150,
                        secrets=secrets,
                        extra_fields=(title, str(folder or ""), str(tags or "")),
                    )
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
                updated = db.execute("""UPDATE sessions SET pinned=coalesce(?,pinned), archived=coalesce(?,archived),
                                  folder=coalesce(?,folder), tags=coalesce(?,tags) WHERE id=?""",
                                  (fields.get("pinned"), fields.get("archived"), fields.get("folder"),
                                   fields.get("tags"), sid)).rowcount == 1
                if updated and ("folder" in fields or "tags" in fields):
                    row = db.execute(
                        "SELECT s.summary, s.folder, s.tags, b.payload "
                        "FROM sessions s JOIN bodies b ON b.id = s.id WHERE s.id=?",
                        (sid,),
                    ).fetchone()
                    if row:
                        try:
                            summary = json.loads(row[0]) if row[0] else {}
                            record = json.loads(row[3]) if row[3] else {}
                        except (ValueError, TypeError):
                            summary, record = {}, {}
                        t, fld, tg, mtxt, ttxt, stxt = _build_session_index_fields(
                            record,
                            title=str(summary.get("title") or record.get("title") or ""),
                            folder=str(row[1] or ""),
                            tags=str(row[2] or ""),
                        )
                        db.execute("UPDATE bodies SET search_text=? WHERE id=?", (stxt, sid))
                        if self._fts_mode != "none":
                            db.execute("DELETE FROM sessions_fts WHERE id=?", (sid,))
                            db.execute(
                                "INSERT INTO sessions_fts(id, title, folder, tags, messages_text, tool_text) VALUES (?,?,?,?,?,?)",
                                (sid, t, fld, tg, mtxt, ttxt),
                            )
                return updated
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
                return self._prune(db, active, fts_enabled=(self._fts_mode != "none"))
        finally:
            self._invalidate_usage_cache()

    def clear_history(self) -> None:
        self.last_vacuum_warning = None
        try:
            with self._connection(write=True) as db:
                db.execute("DELETE FROM sessions")
                db.execute("DELETE FROM ui_state")
                if self._fts_mode != "none":
                    db.execute("DELETE FROM sessions_fts")
            try:
                with self._connection(write=False) as db:
                    db.isolation_level = None
                    db.execute("VACUUM")
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except (HistoryError, sqlite3.Error, OSError):
                self.last_vacuum_warning = (
                    "История очищена, но сжатие файла базы (VACUUM) завершилось с ошибкой."
                )
        finally:
            self._invalidate_usage_cache()

    def backup_to(self, dest_path: Path | str) -> Path:
        """Create a consistent SQLite hot backup at `dest_path` using sqlite3 Connection.backup()."""
        dest = Path(dest_path)
        if dest.is_symlink() or dest.parent.is_symlink():
            raise HistoryError("Нельзя сохранить резервную копию по символической ссылке.")
        try:
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if dest.exists() and not dest.is_file():
                raise HistoryError("Указан некорректный путь для резервной копии.")
            flags = os.O_CREAT | os.O_RDWR | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(dest, flags, 0o600)
            os.close(fd)
            os.chmod(dest, 0o600)
            with self._connection(write=False) as src_db:
                dst_uri = dest.absolute().as_uri() + "?mode=rw"
                with closing(sqlite3.connect(dst_uri, uri=True, timeout=5)) as dst_db:
                    src_db.backup(dst_db)
                    integrity = dst_db.execute("PRAGMA quick_check").fetchone()
                    if not integrity or integrity[0] != "ok":
                        raise HistoryError("Проверка целостности резервной копии не пройдена.")
            os.chmod(dest, 0o600)
            return dest
        except HistoryError:
            raise
        except (sqlite3.Error, OSError, ValueError, TypeError) as exc:
            raise HistoryError("Не удалось создать резервную копию базы истории.") from exc
