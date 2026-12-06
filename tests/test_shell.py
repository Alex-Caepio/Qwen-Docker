"""Unit tests for shell.py bounded execution, UTF-8 decoding, and cleanup."""

from __future__ import annotations

import os
import signal
import time

import pytest

from tests.conftest import ensure_mcp_available

ensure_mcp_available()
import shell  # noqa: E402


class TestShellUtf8Bounded:
    """UTF-8 multi-byte boundary decoding tests."""

    def test_decode_utf8_bounded_drops_incomplete_trailing_sequence(self):
        """Splitting a 2-byte or 4-byte UTF-8 character at truncation boundary avoids U+FFFD."""
        text = "Привет мир 🌍!"
        raw = text.encode("utf-8")
        # Cut right inside the 4-byte earth emoji (last byte missing)
        emoji_start = raw.index("🌍".encode("utf-8"))
        cut = raw[: emoji_start + 2]
        decoded = shell.decode_utf8_bounded(cut, truncated=True)
        assert "\ufffd" not in decoded
        assert decoded == "Привет мир "

    def test_decode_utf8_bounded_preserves_complete_text_when_not_truncated(self):
        """Complete UTF-8 bytes are decoded intact when truncated=False."""
        text = "Привет 🌍"
        assert shell.decode_utf8_bounded(text.encode("utf-8"), truncated=False) == text


class TestShellBashTool:
    """Execution bounds, null-byte guard, and timeout cleanup tests for shell.bash."""

    def test_rejects_null_bytes_and_non_string(self):
        """Null bytes and non-string commands return clean exit=2 errors."""
        res_null = shell.bash("echo hi\x00world")
        assert res_null.startswith("exit=2\n")
        assert "нулевой" in res_null.lower() or "null" in res_null.lower()

        res_type = shell.bash(123)  # type: ignore[arg-type]
        assert res_type.startswith("exit=2\n")

    def test_bounds_large_output_and_reports_truncation(self, tmp_path, monkeypatch):
        """Noisy command output is capped at MAX_OUTPUT_BYTES and marked [truncated]."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        res = shell.bash("python3 -c 'print(\"Я\" * 3000)'")
        assert res.startswith("exit=0\n")
        assert "[truncated:" in res
        assert "\ufffd" not in res
        assert len(res.encode("utf-8")) < shell.MAX_OUTPUT_BYTES + 200

    def test_timeout_kills_process_group(self, tmp_path, monkeypatch):
        """Timed-out commands terminate their process group and exit 124."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "0.3")
        pid_file = tmp_path / "bg.pid"
        res = shell.bash(f"sleep 30 & echo $! > {pid_file}; sleep 30")
        assert res.startswith("exit=124\n")
        assert "[timeout" in res
        if pid_file.is_file():
            bg_pid = int(pid_file.read_text(encoding="utf-8").strip())
            time.sleep(0.1)
            with pytest.raises(ProcessLookupError):
                os.kill(bg_pid, 0)
