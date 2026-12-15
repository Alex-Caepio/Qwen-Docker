"""Unit tests for safe Markdown/JSON chat export and lock-free EventBus publishing."""

from __future__ import annotations

import queue
import threading

from qwen_ui_server.chat_export import build_export_payload, export_archived
from qwen_ui_server.event_bus import EventBus


def test_chat_export_escapes_details_fences_and_renders_logs():
    secret = "sk-archived-secret-token-999"
    payload = build_export_payload(
        safe_session={"active_session_id": "s1", "active_session_title": "Test"},
        safe_flags={"provider": "openai\n## Injected", "model": "gpt-test"},
        safe_messages=[
            {
                "role": "assistant\n### Fake",
                "ts": "2026-01-01T00:00:00Z",
                "name": "helper\r\nheading",
                "attachments": [{"name": "notes\n.txt", "size": 12}],
                "reasoning": "Thought before </details> and </DETAILS> and </ details>",
                "content": "Answer body",
                "tool_calls": [
                    {
                        "name": "bash",
                        "arguments": {"cmd": "echo ```triple``` and ````quad````"},
                    }
                ],
            }
        ],
        safe_logs=[
            {"ts": "12:00:00", "level": "INFO", "source": "client", "text": "Line with ```fences``` inside"},
            {"stream": "stderr", "msg": "Second line"},
        ],
    )

    md = payload["markdown"]
    # Newlines in metadata/role/attachments collapsed to single lines
    assert "- Провайдер: openai ## Injected" in md
    assert "### assistant ### Fake (2026-01-01T00:00:00Z) — helper heading" in md
    assert "- Вложение: notes .txt (12 байт)" in md

    # </details variants inside reasoning must be escaped so <details> stays closed once
    assert md.count("</details>") == 1
    assert "</DETAILS>" not in md
    assert md.count("&lt;/details") == 3

    # Dynamic backtick fence exceeds longest fence run in tool_calls (```` -> `````)
    assert "`````json\n" in md
    assert "\n`````\n" in md

    # Logs section rendered cleanly inside dynamic code fence when safe_logs non-empty
    assert "\n## Логи\n" in md
    assert "[12:00:00 | INFO | client] Line with ```fences``` inside" in md
    assert "[stderr] Second line" in md
    assert f"{secret}" not in md

    no_logs = build_export_payload(
        safe_session={},
        safe_flags={"provider": "openai", "model": "gpt-test"},
        safe_messages=[],
        safe_logs=[],
    )
    assert "## Логи" not in no_logs["markdown"]


def test_export_archived_redacts_all_string_flags():
    secret_a = "sk-secret-flag-alpha-12345"
    secret_b = "tok-secret-flag-beta-67890"
    rec = {
        "id": "arch-1",
        "title": f"Session using {secret_a}",
        "flags": {
            "provider": "openai",
            "base_url": f"https://user:{secret_a}@api.example.com/v1",
            "model": f"custom/{secret_b}",
        },
        "messages": [{"role": "user", "content": f"hello {secret_b}"}],
        "logs": [{"ts": "12:00", "text": f"token={secret_a}"}],
    }
    exported = export_archived(rec, (secret_a, secret_b), default_steps=20)
    dumped = str(exported)
    assert secret_a not in dumped
    assert secret_b not in dumped
    assert exported["session"]["flags"]["model"] != f"custom/{secret_b}"


def test_event_bus_publish_does_not_hold_sub_lock_during_queue_io_and_evicts_dead():
    bus = EventBus()

    entered_get = threading.Event()
    release_get = threading.Event()

    class _SlowFullQueue:
        """Simulates a full subscriber queue whose drain briefly blocks during get_nowait."""

        def put_nowait(self, item):
            if item is not None and item[0] != "resync":
                raise queue.Full

        def get_nowait(self):
            entered_get.set()
            release_get.wait(timeout=2.0)
            raise queue.Empty

    slow_q = _SlowFullQueue()
    with bus._sub_lock:
        bus._subscribers.add(slow_q)  # type: ignore[arg-type]

    pub_thread = threading.Thread(
        target=lambda: bus.publish("state", '{"ok":true}', state_seq=7),
        daemon=True,
    )
    pub_thread.start()
    assert entered_get.wait(timeout=2.0)

    # While publish() is mid-drain on slow_q, _sub_lock MUST be free for register/remove/has_subscribers
    other_q = bus.register(max_subscribers=8)
    assert bus.has_subscribers()
    bus.remove(other_q)
    release_get.set()
    pub_thread.join(timeout=2.0)

    # Double-Full subscriber receives None sentinel and is evicted under _sub_lock
    class _AlwaysFullQueue:
        def __init__(self):
            self.items = []

        def put_nowait(self, item):
            self.items.append(item)
            if item is not None:
                raise queue.Full

        def get_nowait(self):
            raise queue.Empty

    dead_q = _AlwaysFullQueue()
    with bus._sub_lock:
        bus._subscribers.add(dead_q)  # type: ignore[arg-type]
    bus.publish("state", "{}", state_seq=8)
    assert None in dead_q.items
    assert dead_q not in bus.subscribers
