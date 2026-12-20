"""File messages use a single, isolated model request. No real network or model."""

import base64
from io import BytesIO
import json
import urllib.error
from zipfile import ZipFile
import zlib

import pytest

from qwen_ui_server import AppController
from qwen_ui_server.chat_attachments import MAX_FILE_BYTES, _build_native_content, _parse_inputs
from qwen_ui_server.constants import MAX_REQUEST_BODY_BYTES
from tests.ui_http import post_json


PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lQAAAABJRU5ErkJggg==")


def _prepare_message_for_test(text, files):
    caption, metadata, entries = _parse_inputs(text, files)
    return caption, metadata, _build_native_content(caption, entries)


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
    caption, files, content = _prepare_message_for_test("", [upload("plan.docx", word_doc()), upload("a.md", b"# Title")])
    assert caption and [f["name"] for f in files] == ["plan.docx", "a.md"]
    assert isinstance(content, str)
    assert "Строка 1\nСтрока 2" in content and "# Title" in content
    assert all("data" not in file for file in files)


def test_native_vision_and_pdf_parts():
    _, _, parts = _prepare_message_for_test("Что здесь?", [upload("photo.PNG", PNG), upload("report.pdf", b"%PDF-1.6\n%%EOF")])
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
        _prepare_message_for_test("Read", files)


def test_total_binary_limit():
    with pytest.raises(ValueError):
        _prepare_message_for_test("Read", [upload("a.png", PNG + bytes(MAX_FILE_BYTES))])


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


def test_provider_404_is_distinct_from_a_missing_upload_route(chat, monkeypatch):
    ctrl, body = chat

    def reject(*args, **kwargs):
        raise urllib.error.HTTPError("https://example.invalid", 404, "Not found", {}, BytesIO(b"draft-only"))

    monkeypatch.setattr(ctrl._opener, "open", reject)
    status, data = request(ctrl, body)
    assert status == 502
    assert "провайдера" in data["error"] and "HTTP 404" in data["error"]
    assert "draft-only" not in str(data)
    assert not ctrl._session["attachment_busy"] and not ctrl._messages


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


def make_pdf(text: str = "", *, compressed: bool = False) -> bytes:
    if text:
        # Poppler clips text outside the page. Keep even the over-limit sample visible.
        lines = [text[i:i + 200] for i in range(0, len(text), 200)]
        width = max(200, 20 + 12 * max(map(len, lines)))
        height = max(100, 40 + 14 * len(lines))
        content = " T* ".join(f"({line}) Tj" for line in lines)
        stream = f"BT /F1 12 Tf 14 TL 10 {height - 20} Td {content} ET\n".encode("latin1")
        if compressed:
            stream = zlib.compress(stream)
            stream_dict = f"<< /Length {len(stream)} /Filter /FlateDecode >>".encode()
        else:
            stream_dict = f"<< /Length {len(stream)} >>".encode()
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            (f"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Contents 4 0 R "
             "/Resources << /Font << /F1 5 0 R >> >> >> endobj\n").encode(),
            b"4 0 obj " + stream_dict + b" stream\n" + stream + b"\nendstream endobj\n",
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        ]
    else:
        objs = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] >> endobj\n",
        ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(out)


@pytest.mark.parametrize(("reason", "pdf_fallback"), [("length", False), ("max_tokens", True), ("stop", False)])
def test_attachment_finish_reason_survives_reload(chat, tmp_path, monkeypatch, reason, pdf_fallback):
    ctrl, body = chat
    if pdf_fallback:
        body["files"] = [upload("notes.pdf", make_pdf("Text to summarize"))]

    def respond(req, timeout):
        content = json.loads(req.data)["messages"][1]["content"]
        if pdf_fallback and isinstance(content, list):
            raise urllib.error.HTTPError(req.full_url, 415, "PDF unsupported", {}, BytesIO(b""))
        choice = {"message": {"content": "Answer"}, "finish_reason": reason}
        return BytesIO(json.dumps({"choices": [choice]}).encode())

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, data = request(ctrl, body)
    assert status == 200
    restored = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db")
    for messages in (data["state"]["messages"], restored.get_state()["messages"]):
        reply = messages[-1]
        assert reply["attachment_turn"] and reply["content"] == "Answer"
        assert reply.get("finish_reason") == reason
        assert reply.get("truncated", False) is (reason != "stop")


def test_pdf_falls_back_to_extracted_text_when_model_rejects_file_part(chat, tmp_path, monkeypatch):
    ctrl, body = chat
    pdf = make_pdf("Audit finding alpha-7", compressed=True)
    body["files"] = [upload("report.pdf", pdf)]
    seen = []

    def respond(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            assert payload["messages"][1]["content"][1]["type"] == "file"
            raise urllib.error.HTTPError(
                req.full_url, 422, "Unprocessable Entity", {},
                BytesIO(b'{"error":{"message":"Invalid value: \'file\'. Supported values are: \'text\', \'image_url\'."}}'),
            )
        return BytesIO(b'{"choices":[{"message":{"content":"Found alpha-7"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, data = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    assert isinstance(seen[1]["messages"][1]["content"], str)
    assert "Audit finding alpha-7" in seen[1]["messages"][1]["content"]
    assert data["state"]["messages"][-1]["content"] == "Found alpha-7"
    assert not ctrl._session.get("attachment_busy")
    assert b"Audit finding" not in (tmp_path / "chat.db").read_bytes()


def test_mixed_image_and_pdf_keeps_image_on_text_fallback(chat, monkeypatch):
    ctrl, body = chat
    body["files"] = [upload("screen.png", PNG), upload("report.pdf", make_pdf("Page one summary"))]
    seen = []

    def respond(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"unsupported file"))
        return BytesIO(b'{"choices":[{"message":{"content":"Combined answer"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, data = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    parts = seen[1]["messages"][1]["content"]
    assert parts[1]["type"] == "image_url"
    assert parts[2] == {"type": "text", "text": "Документ «report.pdf»\nPage one summary"}
    assert data["state"]["messages"][-1]["content"] == "Combined answer"


def test_pdf_pure_python_fallback_works_without_pypdf_or_pdftotext(chat, monkeypatch):
    import builtins
    import shutil

    ctrl, body = chat
    body["files"] = [upload("plain.pdf", make_pdf("Stdlib fallback works", compressed=True))]
    real_import = builtins.__import__

    def no_pypdf(name, *args, **kwargs):
        if name == "pypdf" or name.startswith("pypdf."):
            raise ImportError("blocked for test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_pypdf)
    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    seen = []

    def respond(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"no file"))
        return BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, _ = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    assert "Stdlib fallback works" in seen[1]["messages"][1]["content"]


def test_scanned_pdf_renders_pages_or_explains_vision_requirement(chat, monkeypatch):
    import shutil

    ctrl, body = chat
    body["files"] = [upload("scan.pdf", make_pdf(""))]
    monkeypatch.setattr(shutil, "which", lambda cmd: "/usr/bin/pdftoppm" if cmd == "pdftoppm" else None)

    from qwen_ui_server import chat_attachments

    monkeypatch.setattr(chat_attachments, "_pdf_render_pages", lambda raw, max_bytes: ([PNG], 1))
    seen = []

    def respond_vision(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"no file"))
        return BytesIO(b'{"choices":[{"message":{"content":"Scanned page read"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond_vision)
    status, data = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    assert seen[1]["messages"][1]["content"][-1]["image_url"]["url"].startswith("data:image/png;base64,")
    assert data["state"]["messages"][-1]["content"] == "Scanned page read"

    def reject_both(req, timeout):
        raise urllib.error.HTTPError(
            req.full_url, 422, "Unprocessable", {}, BytesIO(b"secret-body image_url unsupported"),
        )

    monkeypatch.setattr(ctrl._opener, "open", reject_both)
    status2, err2 = request(ctrl, body)
    assert status2 == 422
    assert "secret-body" not in str(err2)
    assert "скан" in err2["error"].lower()


def test_encrypted_pdf_reports_password_error_on_fallback(chat, monkeypatch):
    import pypdf

    w = pypdf.PdfWriter()
    w.add_blank_page(100, 100)
    w.encrypt("secret")
    buf = BytesIO()
    w.write(buf)

    ctrl, body = chat
    body["files"] = [upload("locked.pdf", buf.getvalue())]

    def reject(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"bad pdf"))

    monkeypatch.setattr(ctrl._opener, "open", reject)
    status, err = request(ctrl, body)
    assert status == 400 and "парол" in err["error"].lower()


def test_reasoning_model_uses_max_completion_tokens(chat, monkeypatch):
    ctrl, body = chat
    ctrl._session["flags"]["model"] = "gpt-5"
    ctrl._session["flags"]["max_tokens"] = 1024
    seen = []

    def respond(req, timeout):
        seen.append(json.loads(req.data))
        return BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    assert request(ctrl, body)[0] == 200
    assert seen[0].get("max_completion_tokens") == 1024
    assert "max_tokens" not in seen[0]


def test_real_pdftoppm_renders_scanned_pdf(chat, monkeypatch):
    import shutil

    if not shutil.which("pdftoppm"):
        pytest.skip("pdftoppm not installed")

    ctrl, body = chat
    body["files"] = [upload("scan.pdf", make_pdf(""))]
    seen = []

    def respond(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"no file"))
        return BytesIO(b'{"choices":[{"message":{"content":"Blank page rendered"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, data = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    img_part = seen[1]["messages"][1]["content"][-1]
    assert img_part["type"] == "image_url"
    assert img_part["image_url"]["url"].startswith("data:image/png;base64,")
    assert data["state"]["messages"][-1]["content"] == "Blank page rendered"


def test_pdftotext_extraction_path_works_without_pypdf(chat, monkeypatch):
    import builtins
    import shutil

    if not shutil.which("pdftotext"):
        pytest.skip("pdftotext not installed")

    ctrl, body = chat
    body["files"] = [upload("doc.pdf", make_pdf("Poppler extracted text", compressed=True))]
    real_import = builtins.__import__

    def no_pypdf(name, *args, **kwargs):
        if name == "pypdf" or name.startswith("pypdf."):
            raise ImportError("blocked for test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_pypdf)
    seen = []

    def respond(req, timeout):
        payload = json.loads(req.data)
        seen.append(payload)
        if len(seen) == 1:
            raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable", {}, BytesIO(b"no file"))
        return BytesIO(b'{"choices":[{"message":{"content":"Read via poppler"}}]}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    status, _ = request(ctrl, body)
    assert status == 200 and len(seen) == 2
    assert "Poppler extracted text" in seen[1]["messages"][1]["content"]


def test_pdf_fallback_enforces_text_limit_and_safe_error_hints(chat, monkeypatch):
    ctrl, body = chat
    long_pdf = make_pdf("A" * 100001, compressed=True)
    body["files"] = [upload("huge.pdf", long_pdf)]
    monkeypatch.setattr(
        ctrl._opener,
        "open",
        lambda req, timeout: (_ for _ in ()).throw(
            urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"no file"))
        ),
    )
    status, err = request(ctrl, body)
    assert status == 400 and "100 000" in err["error"]

    body["files"] = [upload("screen.png", PNG)]
    monkeypatch.setattr(
        ctrl._opener,
        "open",
        lambda req, timeout: (_ for _ in ()).throw(
            urllib.error.HTTPError(req.full_url, 413, "Payload Too Large", {}, BytesIO(b"secret-png-leak"))
        ),
    )
    status2, err2 = request(ctrl, body)
    assert status2 == 422 and "secret-png-leak" not in str(err2) and "HTTP 413" in err2["error"]


def test_wave4_empty_key_loopback_uds_and_blocked_ui_port(chat, monkeypatch):
    from qwen_ui_server.http_client import get_blocked_loopback_ports

    ctrl, body = chat
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert ctrl._effective_api_key_unlocked("openai") == ("", "none")
    ctrl.port = 9199
    ctrl._session["flags"].update(base_url="http://127.0.0.1:11434/v1", local_llm_uds=False)
    seen = []

    def respond(req, timeout):
        seen.append({
            "headers": {k.lower(): v for k, v in req.header_items()},
            "blocked_ports": get_blocked_loopback_ports(),
        })
        return BytesIO(b'{"choices":[{"message":{"content":"Loopback OK"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}')

    monkeypatch.setattr(ctrl._opener, "open", respond)
    st_local, _ = request(ctrl, body)
    assert st_local == 200 and len(seen) == 1
    assert "authorization" not in seen[0]["headers"]
    assert seen[0]["blocked_ports"] == frozenset({9199})

    # Remote host without local UDS tunnel still requires an API key
    ctrl._session["flags"].update(base_url="https://api.openai.com/v1", local_llm_uds=False)
    st_remote, err_remote = request(ctrl, body)
    assert st_remote == 400 and "API-ключ" in err_remote["error"]

    # Local UDS tunnel permits empty key and omits Authorization
    ctrl._session["flags"].update(base_url="https://api.openai.com/v1", local_llm_uds=True)
    st_uds, _ = request(ctrl, body)
    assert st_uds == 200 and len(seen) == 2
    assert "authorization" not in seen[1]["headers"]


def test_wave4_docx_case_insensitive_dtd_and_zip_entry_cap():
    from qwen_ui_server.chat_attachments import AttachmentError, MAX_DOCX_ZIP_ENTRIES, _docx_text

    dtd_buf = BytesIO()
    with ZipFile(dtd_buf, "w") as archive:
        archive.writestr("word/document.xml", "<!doctype w:document><!Entity x SYSTEM 'file:///etc/passwd'><w:t>ok</w:t>")
    with pytest.raises(AttachmentError):
        _docx_text(dtd_buf.getvalue())

    many_buf = BytesIO()
    with ZipFile(many_buf, "w") as archive:
        for idx in range(MAX_DOCX_ZIP_ENTRIES):
            archive.writestr(f"extra/{idx}.txt", "x")
        archive.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:t>hi</w:t></w:document>')
    with pytest.raises(AttachmentError):
        _docx_text(many_buf.getvalue())


def test_wave4_pdf_page_count_and_render_use_bounded_helper(monkeypatch):
    import builtins
    import shutil
    import subprocess
    from qwen_ui_server import chat_attachments

    real_import = builtins.__import__

    def no_pypdf(name, *args, **kwargs):
        if name == "pypdf" or name.startswith("pypdf."):
            raise ImportError("blocked")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_pypdf)
    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("pdfinfo", "pdftoppm") else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("subprocess.run must not be called")),
    )

    calls = []

    def fake_bounded(cmd, raw, max_stdout_bytes, *, timeout=15.0, max_stderr_bytes=8192):
        calls.append((cmd[0], timeout, max_stderr_bytes))
        if cmd[0].endswith("pdfinfo"):
            return 0, b"Title: Test\nPages: 3\n", b"", False
        return 1, b"", b"Command Line Error: Incorrect Password", False

    monkeypatch.setattr(chat_attachments, "_run_stdin_tool_bounded", fake_bounded)
    assert chat_attachments._pdf_page_count(b"%PDF-1.4\n") == 3
    assert calls[0] == ("/usr/bin/pdfinfo", 5.0, 8192)
    with pytest.raises(chat_attachments.AttachmentError):
        chat_attachments._pdf_render_pages(b"%PDF-1.4\n", 1024 * 1024)

    monkeypatch.setattr(chat_attachments, "_run_stdin_tool_bounded", lambda *a, **kw: (0, b"Pages: 9", b"", True))
    assert chat_attachments._pdf_page_count(b"%PDF-1.4\n") is None
    assert chat_attachments._pdf_render_pages(b"%PDF-1.4\n", 1024 * 1024) == ([], None)


def test_full_chat_attachment_retry_counts_evicted_usage_once(chat, monkeypatch):
    from qwen_ui_server import chat_attachments

    ctrl, body = chat
    monkeypatch.setattr("qwen_ui_server.rpc_reducer.MAX_MESSAGES", 2)
    calls = []

    def complete(*_args, **_kwargs):
        calls.append(True)
        return "Reply", {"prompt_tokens": 100, "completion_tokens": 20}, "stop"

    monkeypatch.setattr(chat_attachments, "_complete", complete)
    assert request(ctrl, body)[0] == 200
    initial = list(ctrl._messages)
    with monkeypatch.context() as patch:
        patch.setattr(ctrl, "persist_state", lambda: False)
        assert request(ctrl, body)[0] == 500
    assert ctrl._messages == initial
    assert ctrl.chat_settings.usage_report()["input"] == 100

    assert request(ctrl, body)[0] == 200
    usage = ctrl.chat_settings.usage_report()
    assert usage["input"] == 200 and usage["requests"] == 2
    ctrl.chat_settings.set_rates({"model": usage["model"], "input": 1, "output": 0, "daily": 0.0002})
    assert request(ctrl, body)[0] == 409
    assert len(calls) == 3


def test_wave7_submit_attachments_rolls_back_on_persist_failure(chat, monkeypatch):
    """If persist_state fails or raises, attachment messages, dirty flag, and usage roll back cleanly."""
    from qwen_ui_server import chat_attachments

    ctrl, _sample = chat
    monkeypatch.setattr(chat_attachments, "_complete", lambda *_a, **_kw: (
        "Reply", {"prompt_tokens": 100, "completion_tokens": 20}, "stop"
    ))
    assert ctrl._messages == []

    # 1. persist_state returns False -> 500 and rollback
    monkeypatch.setattr(ctrl, "persist_state", lambda *_a, **_kw: False)
    st, err = request(
        ctrl,
        {
            "session_id": ctrl._active_session_id,
            "text": "check doc",
            "files": [upload("note.txt", b"hello")],
        },
    )
    assert st == 500 and "сохранить" in err["error"].lower()
    assert ctrl._messages == []
    assert ctrl._dirty is False
    assert ctrl._session["attachment_busy"] is False
    assert ctrl.chat_settings.usage_report()["requests"] == 0

    # 2. persist_state raises -> 500 and rollback without leaking messages
    def boom(*_a, **_kw):
        raise RuntimeError("sqlite busy")

    monkeypatch.setattr(ctrl, "persist_state", boom)
    st2, _ = request(
        ctrl,
        {
            "session_id": ctrl._active_session_id,
            "text": "check doc 2",
            "files": [upload("note.txt", b"hello 2")],
        },
    )
    assert st2 == 500
    assert ctrl._messages == []
    assert ctrl._dirty is False
    assert ctrl._session["attachment_busy"] is False
    assert ctrl.chat_settings.usage_report()["requests"] == 0
