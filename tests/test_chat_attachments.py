"""File messages use a single, isolated model request. No real network or model."""

import base64
from io import BytesIO
import json
import urllib.error
from zipfile import ZipFile

import pytest

from qwen_ui_server import AppController
from qwen_ui_server.chat_attachments import MAX_FILE_BYTES, prepare_message
from qwen_ui_server.constants import MAX_REQUEST_BODY_BYTES
from tests.ui_http import post_json


PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lQAAAABJRU5ErkJggg==")


def upload(name, raw):
    return {"name": name, "data": base64.b64encode(raw).decode()}


def word_doc():
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        archive.writestr("word/document.xml", """<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
        <w:body><w:p><w:r><w:t>Строка</w:t><w:t> 1</w:t></w:r></w:p>
        <w:p><w:r><w:t>Строка 2</w:t></w:r></w:p></w:body></w:document>""")
    return out.getvalue()


def test_text_and_word_are_plain_content():
    caption, files, content = prepare_message("", [upload("plan.docx", word_doc()), upload("a.md", b"# Title")])
    assert caption and [f["name"] for f in files] == ["plan.docx", "a.md"]
    assert isinstance(content, str)
    assert "Строка 1\nСтрока 2" in content and "# Title" in content
    assert all("data" not in file for file in files)


def test_native_vision_and_pdf_parts():
    _, _, parts = prepare_message("Что здесь?", [upload("photo.PNG", PNG), upload("report.pdf", b"%PDF-1.6\n%%EOF")])
    assert parts[0] == {"type": "text", "text": "Что здесь?"}
    assert parts[1]["image_url"]["url"].startswith("data:image/png;base64,")
    assert parts[2]["file"]["file_data"].startswith("data:application/pdf;base64,")
    assert parts[2]["file"]["filename"] == "report.pdf"


@pytest.mark.parametrize("files", [
    [], [None], [upload("a.png", b"text")], [upload("a.jpg", PNG)],
    [upload("a.txt", b"")], [upload("a.docx", b"text")], [upload("a.pdf", b"hello")],
    [upload("a.svg", b"<svg/>")], [upload("b.txt", b"\0a")], [upload("f.txt", b"1")] * 5,
    [upload("a.txt", b"a" * 100001)], [{"name": "a.png", "data": "!!"}],
])
def test_bad_files_are_rejected(files):
    with pytest.raises(ValueError):
        prepare_message("Read", files)


def test_total_binary_limit():
    with pytest.raises(ValueError):
        prepare_message("Read", [upload("a.png", PNG + bytes(MAX_FILE_BYTES))])


def request(ctrl, body, path="/api/chat/attachments"):
    return post_json(ctrl, path, body)


@pytest.fixture()
def chat(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-value")
    ctrl = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db", initial_flags={"provider": "openai"})
    ctrl._session.update(status="running", phase="idle")
    ctrl._session["flags"].update(model="test-model", base_url="https://example.invalid/v1")
    body = {"session_id": ctrl._active_session_id, "text": "Summarize", "files": [upload("notes.txt", b"draft-only")]}
    return ctrl, body


def test_message_goes_only_to_the_model_and_not_to_storage(chat, tmp_path, monkeypatch):
    ctrl, body = chat
    ctrl._scope["content"] = "excluded-scope"
    body["files"].append(upload("screen.png", PNG))
    calls = []

    def respond(req, timeout):
        assert req.full_url == "https://example.invalid/v1/chat/completions"
        payload = json.loads(req.data)
        calls.append(payload)
        assert payload["model"] == "test-model" and "tools" not in payload
        assert "draft-only" in str(payload["messages"]) and "excluded-scope" not in str(payload)
        assert request(ctrl, body)[0] == 409
        return BytesIO(json.dumps({"choices": [{"message": {"content": "Answer"}}],
                                   "usage": {"prompt_tokens": 25, "completion_tokens": 4}}).encode())

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, data = request(ctrl, body)
    assert status == 200 and len(calls) == 1
    assert not ctrl._session.get("attachment_busy")
    assert data["state"]["messages"][-1]["content"] == "Answer"
    assert ctrl.chat_settings.usage_report()["input"] == 25
    assert ctrl._effective_llm_history_unlocked() == []
    assert not ctrl._history_for_ready_sync_unlocked()
    export = ctrl.export_chat()
    assert "notes.txt (10 байт)" in export["markdown"]
    assert "draft-only" not in json.dumps(export)
    assert ctrl.chat_settings.branch_text({
        "id": body["session_id"], "message_id": ctrl._messages[0]["id"], "index": 0, "text": "edited",
    })[0] == 400
    restored = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db")
    assert restored._messages[0]["attachments"][0]["name"] == "notes.txt"
    assert not restored._effective_llm_history_unlocked()
    for marker in (b"draft-only", body["files"][-1]["data"].encode()):
        assert marker not in json.dumps(data).encode()
        assert marker not in (tmp_path / "chat.db").read_bytes()


def test_read_failure_and_model_rejection_keep_chat_unchanged(chat, monkeypatch):
    ctrl, body = chat

    def reject(*args, **kwargs):
        raise urllib.error.HTTPError("https://example.invalid", 400, "bad file", {}, BytesIO(b"draft-only"))

    monkeypatch.setattr(ctrl._opener, "open", reject)
    assert request(ctrl, {**body, "session_id": "old"})[0] == 409
    assert request(ctrl, {**body, "files": []})[0] == 400
    status, result = request(ctrl, body)
    assert status == 422 and "draft-only" not in str(result)
    assert not ctrl._session.get("attachment_busy") and not ctrl._messages
    ctrl._session["phase"] = "thinking"
    assert request(ctrl, body)[0] == 409


def test_larger_body_allowed_only_for_file_route(chat, monkeypatch):
    ctrl, body = chat
    body["files"] = [upload("book.pdf", b"%PDF-1.6\n" + bytes(MAX_REQUEST_BODY_BYTES))]
    assert request(ctrl, body, "/api/chat/prompt")[0] == 413
    monkeypatch.setattr(ctrl._opener, "open", lambda *a, **k: BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}'))
    assert request(ctrl, body)[0] == 200


def test_other_tabs_cannot_reset_or_switch_chat_while_waiting(chat, monkeypatch):
    ctrl, body = chat
    sid = body["session_id"]

    def respond(*args, **kwargs):
        assert ctrl.get_state()["session"]["attachment_busy"]
        assert ctrl.send_prompt("hello")[0] == 409
        assert ctrl.load_session(sid)[0] == 409
        assert ctrl.delete_session(sid)[0] == 409
        assert ctrl.new_chat()[0] == 409
        return BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    assert request(ctrl, body)[0] == 200
    assert not ctrl.get_state()["session"]["attachment_busy"]


def test_provider_failure_never_echoes_request_or_adds_messages(chat, monkeypatch):
    ctrl, body = chat

    def fail(*args, **kwargs):
        raise ValueError("private upstream details")

    monkeypatch.setattr(ctrl._opener, "open", fail)
    status, data = request(ctrl, body)
    assert status == 502 and "private" not in str(data)
    assert not ctrl._session["attachment_busy"] and not ctrl._messages


def test_file_request_respects_budget_and_discards_late_responses(chat, monkeypatch):
    ctrl, body = chat
    with monkeypatch.context() as patch:
        patch.setattr(ctrl.chat_settings, "usage_report", lambda: {"blocked": True})
        patch.setattr(ctrl._opener, "open", lambda *a, **k: pytest.fail("unexpected provider request"))
        assert request(ctrl, body)[0] == 409

    def stop_then_respond(*args, **kwargs):
        ctrl._session_gen += 1
        return BytesIO(b'{"choices":[{"message":{"content":"outdated"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", stop_then_respond)
    assert request(ctrl, body)[0] == 409
    assert not ctrl._session["attachment_busy"] and not ctrl._messages
