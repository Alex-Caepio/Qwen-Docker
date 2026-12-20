"""SQLite chat archive recovery and search behavior."""

from contextlib import closing
import json
import sqlite3

import pytest

from qwen_ui_server.chat_history import HistoryError
from qwen_ui_server.sqlite_history import SQLiteHistory, _extract_excerpt


@pytest.mark.parametrize(("text", "query", "expected"), [
    ("First" + "x" * 50, "first", "First" + "x" * 16 + "..."),
    ("x" * 50 + "Last", "last", "..." + "x" * 17 + "Last"),
    ("pre " + "x" * 50, "x" * 30, "..." + "x" * 18 + "..."),
    ("Neue Straße", "STRASSE", "Neue Straße"),
])
def test_excerpt_preserves_match_at_edges_and_respects_limit(text, query, expected):
    assert _extract_excerpt([{"role": "user", "content": text}], query, max_len=24) == expected


def test_excerpt_spans_turns_without_exposing_redacted_text():
    empty = [{"role": "user"}, {"role": "assistant", "content": "   "}, {"role": "tool"}]
    assert _extract_excerpt(empty, "word") == ""
    messages = [
        {"role": "user", "content": "private first"},
        {"role": "assistant", "content": "second\nline"},
    ]
    assert _extract_excerpt(messages, "") == ""
    for query in ("first second", "private"):
        assert _extract_excerpt(messages, query, secrets=("private",)) == "*** first second line"


@pytest.mark.parametrize("version", [0, 2])
def test_unrelated_database_keeps_its_tables(tmp_path, version):
    path = tmp_path / "existing.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE notes AS SELECT 'keep me' AS text")
        db.execute(f"PRAGMA user_version={version}")
    with pytest.raises(HistoryError):
        SQLiteHistory(path)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT text FROM notes").fetchall() == [("keep me",)]
        assert db.execute("PRAGMA user_version").fetchone() == (version,)


def test_archive_rechecks_links_before_writing(tmp_path):
    history = SQLiteHistory(tmp_path / "chat.db")
    history.put({"id": "session_1"}, ())
    moved = history.path.rename(tmp_path / "moved.db")
    history.path.symlink_to(moved)
    assert history.revision() is None
    with pytest.raises(HistoryError):
        SQLiteHistory(history.path)
    with pytest.raises(HistoryError):
        history.delete("session_1")
    assert SQLiteHistory(moved).get("session_1") is not None


def test_invalid_database_and_backup_destinations_preserve_source(tmp_path):
    history = SQLiteHistory(tmp_path / "chat.db")
    history.put({"id": "session_1"}, ())
    for path in (tmp_path, history.path / "copy.db"):
        with pytest.raises(HistoryError):
            SQLiteHistory(path)
        with pytest.raises(HistoryError):
            history.backup_to(path)
    assert history.get("session_1") is not None


def test_invalid_record_rolls_back_whole_batch(tmp_path):
    history = SQLiteHistory(tmp_path / "chat.db")
    records = [{"id": "session_1", "title": "New title"}, {"id": "short"}]
    with pytest.raises(HistoryError):
        history.commit({"active_session_id": "session_1"}, records, (), set())
    assert history.read_state() == {}
    assert history.summaries() == []
    assert history.search("New title") == []


@pytest.mark.parametrize("saved_at", [None, "2026-03-01T22:00:00.1234567"])
def test_migration_prefers_longer_archive_when_times_are_missing_or_equal(tmp_path, saved_at):
    session_dir = tmp_path / "sessions"
    session_dir.mkdir()
    sid = "session_1"
    question = {"role": "user", "content": "Question"}
    answer = {"role": "assistant", "content": "Answer"}
    snapshot = {"active_session_id": sid, "saved_at": saved_at, "messages": [question]}
    archive = {"updated_at": "2026-03-02T00:00:00.123456+02:00", "messages": [question, answer]}
    (tmp_path / "ui_state.json").write_text(json.dumps(snapshot))
    (session_dir / f"{sid}.json").write_text(json.dumps(archive))

    history = SQLiteHistory(tmp_path / "ui_state.sqlite3")
    assert history.read_state()["messages"] == [question, answer]
    backup, = [s for s in history.summaries() if s["id"] != sid]
    assert history.get(backup["id"])["messages"] == [dict(question, copied=True)]


@pytest.mark.parametrize("fallback", ["unicode61", "none"])
def test_new_archive_search_with_limited_fts_support(tmp_path, monkeypatch, fallback):
    class LimitedFTS(sqlite3.Connection):
        def execute(self, sql, *args):
            if "USING fts5" in sql and ("trigram" in sql or fallback == "none"):
                raise sqlite3.OperationalError("unsupported tokenizer")
            return super().execute(sql, *args)

    connect = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, factory=LimitedFTS, **kw))
    archive = SQLiteHistory(tmp_path / "chat.db")
    assert archive._fts_mode == fallback
    archive.put({"id": "session_1", "title": "Summer holidays!"}, ())
    archive.put({"id": "session_2", "title": "Summer family holidays"}, ())
    assert archive.search("summer hol") == ["session_1"]
    assert archive.search_with_snippets("!") == (["session_1"], {"session_1": "Summer holidays!"})
    assert archive.search(" ") == []
    assert archive.search_with_snippets("") == ([], {})


def test_corrupt_rows_do_not_block_snippets_or_reindexing_other_chats(tmp_path):
    history = SQLiteHistory(tmp_path / "chat.db")
    for sid in ("bad_body", "bad_summary", "healthy_chat"):
        history.put({"id": sid, "title": "Holiday notes"}, ())
    with history._connection(write=True) as db:
        db.execute("UPDATE bodies SET payload='{' WHERE id='bad_body'")
        db.execute("UPDATE sessions SET summary='{' WHERE id='bad_summary'")
    ids, excerpts = history.search_with_snippets("holiday")
    assert set(ids) == {"bad_body", "bad_summary", "healthy_chat"}
    assert excerpts == {"bad_summary": "Holiday notes", "healthy_chat": "Holiday notes"}
    assert history.organize("bad_body", {"folder": "Recovered"})
    assert history.search("Recovered") == ["bad_body"]

    with history._connection(write=True) as db:
        db.execute("PRAGMA user_version=1")
        payload = {"messages": [None, {"role": "user", "content": "Seaside"}]}
        db.execute("UPDATE bodies SET payload=? WHERE id='healthy_chat'", (json.dumps(payload),))
    restored = SQLiteHistory(history.path)
    assert restored.search("Seaside") == ["healthy_chat"]
    assert restored.get("healthy_chat")["title"] == "Seaside"
