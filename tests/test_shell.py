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
        res = shell.bash("python3 -c 'print(\"Я\" * 10000)'")
        assert res.startswith("exit=0\n")
        assert "[truncated:" in res
        assert "\ufffd" not in res
        assert len(res.encode("utf-8")) < shell.MAX_OUTPUT_BYTES + 200

    def test_timeout_kills_process_group(self, tmp_path, monkeypatch):
        """Timed-out commands terminate their process group and exit 124."""
        monkeypatch.setattr(shell, "KILL_GRACE_SECONDS", 0.15)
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

    @pytest.mark.parametrize("bad_timeout", ["inf", "-inf", "nan", "Infinity"])
    def test_non_finite_shell_timeout_falls_back_to_default(
        self, tmp_path, monkeypatch, bad_timeout
    ):
        """Non-finite QWEN_SHELL_TIMEOUT values are ignored in favor of SHELL_TIMEOUT."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", bad_timeout)
        seen_timeouts = []

        class _FakeProc:
            pid = 999999
            stdout = None

            def wait(self, timeout=None):
                seen_timeouts.append(timeout)
                return 0

            def poll(self):
                return 0

        monkeypatch.setattr(shell.subprocess, "Popen", lambda *a, **kw: _FakeProc())
        monkeypatch.setattr(shell.os, "getpgid", lambda _pid: 999999)
        res = shell.bash("echo ok")
        assert res.startswith("exit=0\n")
        assert seen_timeouts == [shell.SHELL_TIMEOUT]

    def test_minimal_env_allowlist_strips_api_keys_and_secrets(self, tmp_path, monkeypatch):
        """shell.bash passes only safe allowlisted env vars and strips API keys / BASH_ENV."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("OPENAI_API_KEY", "sk-leak-check")
        monkeypatch.setenv("AIMLAPI_API_KEY", "aiml-leak-check")
        monkeypatch.setenv("BASH_ENV", str(tmp_path / "nonexistent_rc"))
        res = shell.bash("env")
        assert res.startswith("exit=0\n")
        assert "PATH=" in res
        assert "sk-leak-check" not in res
        assert "aiml-leak-check" not in res
        assert "OPENAI_API_KEY" not in res
        assert "AIMLAPI_API_KEY" not in res
        assert "BASH_ENV" not in res

    def test_timeout_preserves_partial_output_when_detached_child_holds_stdout(
        self, tmp_path, monkeypatch
    ):
        """Incremental read1 capture preserves partial output even if a setsid child holds stdout open."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "0.4")
        pid_file = tmp_path / "detached.pid"
        py_script = tmp_path / "spawn.py"
        py_script.write_text(
            "import os, sys, time\n"
            "p = os.fork()\n"
            "if p == 0:\n"
            "    os.setsid()\n"
            "    with open(sys.argv[1], 'w') as f:\n"
            "        f.write(str(os.getpid()))\n"
            "    time.sleep(15)\n"
            "else:\n"
            "    print('partial-before-hang', flush=True)\n"
            "    time.sleep(15)\n",
            encoding="utf-8",
        )
        cmd = f'python3 "{py_script}" "{pid_file}"'
        try:
            res = shell.bash(cmd)
            assert res.startswith("exit=124\n")
            assert "partial-before-hang" in res
            assert "[timeout" in res
        finally:
            if pid_file.is_file():
                try:
                    os.kill(int(pid_file.read_text(encoding="utf-8").strip()), signal.SIGKILL)
                except OSError:
                    pass

    def test_kill_all_active_pgids_never_blocks_on_lock(self, monkeypatch):
        """_kill_all_active_pgids uses atomic snapshot without acquiring _ACTIVE_PGIDS_LOCK."""
        killed = []
        monkeypatch.setattr(shell, "_kill_pgid", lambda pgid, sig: killed.append((pgid, sig)))
        shell._register_pgid(424242)
        try:
            with shell._ACTIVE_PGIDS_LOCK:
                shell._kill_all_active_pgids()
            assert (424242, signal.SIGKILL) in killed
        finally:
            shell._unregister_pgid(424242)

    def test_head_and_tail_truncation_preserves_both_ends_and_utf8(self, tmp_path, monkeypatch):
        """Large outputs preserve both head and tail without broken UTF-8 sequences."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        res = shell.bash(
            "python3 -c 'print(\"HEAD_MARKER\"); print(\"Я\" * 10000); print(\"TAIL_MARKER\")'"
        )
        assert res.startswith("exit=0\n")
        assert "HEAD_MARKER" in res
        assert "TAIL_MARKER" in res
        assert "[truncated:" in res
        assert "\ufffd" not in res
        assert len(res.encode("utf-8")) < shell.MAX_OUTPUT_BYTES + 200

    def test_background_child_in_pgid_terminated_on_normal_exit(self, tmp_path, monkeypatch):
        """Background cmd & in the same process group is terminated on exit instead of leaking."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        pid_file = tmp_path / "bg_exit.pid"
        res = shell.bash(f"sleep 30 & echo $! > {pid_file}; echo done")
        assert res == "exit=0\ndone\n"
        bg_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ProcessLookupError):
            os.kill(bg_pid, 0)
        assert not shell._ACTIVE_PGIDS

    def test_rlimits_enforced_and_hard_clamped(self, tmp_path, monkeypatch):
        """Child bash inherits clamped hard rlimits (FSIZE, NOFILE, AS, NPROC)."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        monkeypatch.setenv("QWEN_SHELL_RLIMIT_FSIZE", "65536")
        monkeypatch.setenv("QWEN_SHELL_RLIMIT_NOFILE", "256")
        res = shell.bash("ulimit -Hn; python3 -c \"open('big.bin','wb').write(b'A'*200000)\"")
        assert not res.startswith("exit=0\n")
        assert "256" in res.splitlines()[1]
        assert (tmp_path / "big.bin").stat().st_size <= 65536

    def test_invalid_cwd_and_subsecond_timeout_label(self, tmp_path, monkeypatch):
        """Non-existent QWEN_SHELL_CWD fails cleanly and sub-second timeouts format accurately."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path / "missing_dir"))
        res_cwd = shell.bash("pwd")
        assert res_cwd.startswith("exit=127\n")

        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "0.2")
        res_to = shell.bash("sleep 2")
        assert res_to.startswith("exit=124\n")
        assert "[timeout after 0.2s]" in res_to

    def test_non_fileno_stream_uses_shared_bounded_pump(self, tmp_path, monkeypatch):
        """Mocked non-fileno stdout streams share _pump_stream_to_buffer and preserve head+tail bounds."""
        import io

        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        payload = ("HEAD_FALLBACK\n" + ("A" * 15000) + "\nTAIL_FALLBACK").encode("utf-8")

        class _MockProc:
            pid = 888888
            stdout = io.BytesIO(payload)

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

        monkeypatch.setattr(shell.subprocess, "Popen", lambda *a, **kw: _MockProc())
        monkeypatch.setattr(shell.os, "getpgid", lambda _pid: 888888)
        monkeypatch.setattr(shell, "_pgid_alive", lambda _pgid: False)
        res = shell.bash("echo mock")
        assert res.startswith("exit=0\n")
        assert "HEAD_FALLBACK" in res
        assert "TAIL_FALLBACK" in res
        assert "[truncated:" in res

    def test_shell_limit_defaults_and_env_overrides(self, tmp_path, monkeypatch):
        """Verify raised defaults (300s, 12000B, no default RLIMIT_AS, 4096 NOFILE) and env overrides."""
        import resource

        monkeypatch.delenv("QWEN_SHELL_TIMEOUT", raising=False)
        monkeypatch.delenv("QWEN_SHELL_MAX_OUTPUT_BYTES", raising=False)
        monkeypatch.delenv("QWEN_SHELL_RLIMIT_AS", raising=False)
        monkeypatch.delenv("QWEN_SHELL_RLIMIT_FSIZE", raising=False)
        monkeypatch.delenv("QWEN_SHELL_RLIMIT_NOFILE", raising=False)
        monkeypatch.delenv("QWEN_SHELL_RLIMIT_NPROC", raising=False)

        assert shell.DEFAULT_SHELL_TIMEOUT == 300.0
        assert shell.SHELL_TIMEOUT == 300.0
        assert shell.DEFAULT_MAX_OUTPUT_BYTES == 12000
        assert shell.MAX_OUTPUT_BYTES == 12000
        assert shell.DEFAULT_RLIMIT_AS is None
        assert shell.DEFAULT_RLIMIT_NOFILE == 4096

        # RLIMIT_AS is not applied by default (safe for Go/Node/Rust virtual address space)
        default_rlimits = dict(shell._build_shell_rlimits())
        rlimit_as = getattr(resource, "RLIMIT_AS", None)
        rlimit_nofile = getattr(resource, "RLIMIT_NOFILE", None)
        rlimit_nproc = getattr(resource, "RLIMIT_NPROC", None)
        if rlimit_as is not None:
            assert rlimit_as not in default_rlimits
        if rlimit_nofile is not None:
            _cur_soft, cur_hard = resource.getrlimit(rlimit_nofile)
            expected_nofile = 4096 if cur_hard == resource.RLIM_INFINITY else min(4096, cur_hard)
            assert default_rlimits[rlimit_nofile] == (expected_nofile, expected_nofile)

        # Verify _clamp_rlimit raises soft up to bound when raise_soft=True (e.g. Docker 1024:1048576)
        monkeypatch.setattr(shell.resource, "getrlimit", lambda _res: (1024, 1048576))
        assert shell._clamp_rlimit(rlimit_nofile or 7, 4096, raise_soft=True) == (4096, 4096)
        assert shell._clamp_rlimit(rlimit_nofile or 7, 4096, raise_soft=False) == (1024, 4096)
        monkeypatch.undo()

        # Explicit QWEN_SHELL_RLIMIT_AS and QWEN_SHELL_RLIMIT_NPROC overrides work
        monkeypatch.setenv("QWEN_SHELL_RLIMIT_AS", "1073741824")
        monkeypatch.setenv("QWEN_SHELL_RLIMIT_NPROC", "64")
        custom_rlimits = dict(shell._build_shell_rlimits())
        if rlimit_as is not None:
            assert rlimit_as in custom_rlimits
            assert custom_rlimits[rlimit_as][1] <= 1073741824
        if rlimit_nproc is not None:
            assert rlimit_nproc in custom_rlimits
            assert custom_rlimits[rlimit_nproc][1] <= 64

        # Output larger than old 3500B limit passes untruncated under new 12000B default
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        medium_res = shell.bash("python3 -c 'print(\"M\" * 5000)'")
        assert medium_res.startswith("exit=0\n")
        assert "[truncated:" not in medium_res
        assert ("M" * 5000) in medium_res

        # QWEN_SHELL_MAX_OUTPUT_BYTES overrides truncation cap; invalid values fall back cleanly
        monkeypatch.setenv("QWEN_SHELL_MAX_OUTPUT_BYTES", "400")
        capped_res = shell.bash("python3 -c 'print(\"X\" * 1000)'")
        assert capped_res.startswith("exit=0\n")
        assert "[truncated:" in capped_res
        assert len(capped_res.encode("utf-8")) < 600

        for bad_bytes in ("0", "-10", "not-an-int"):
            monkeypatch.setenv("QWEN_SHELL_MAX_OUTPUT_BYTES", bad_bytes)
            assert shell._resolve_max_output_bytes() == shell.MAX_OUTPUT_BYTES

    def test_wave4_sanitizes_control_chars_and_terminates_setsid_descendants(self, tmp_path, monkeypatch):
        """Wave 4: ANSI/NUL bytes are stripped from shell output and detached setsid descendants are cleaned up."""
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")

        # 1) NUL and ANSI CSI/OSC sequences stripped while tabs/newlines preserved
        ansi_res = shell.bash(
            "python3 -c 'import sys; sys.stdout.buffer.write(b\"\\x1b[31mRED\\x1b[0m\\x00\\tOK\\x1b]0;title\\x07\\n\")'"
        )
        assert ansi_res == "exit=0\nRED\tOK\n"
        assert "\x00" not in ansi_res
        assert "\x1b" not in ansi_res

        # 2) Detached setsid grandchild is tracked and killed on timeout/exit (no orphan sleep remaining)
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "0.3")
        pid_file = tmp_path / "setsid.pid"
        spawner = tmp_path / "spawn_setsid.py"
        spawner.write_text(
            "import os, sys, time\n"
            "p = os.fork()\n"
            "if p == 0:\n"
            "    os.setsid()\n"
            "    with open(sys.argv[1], 'w') as f:\n"
            "        f.write(str(os.getpid()))\n"
            "    time.sleep(20)\n"
            "time.sleep(20)\n",
            encoding="utf-8",
        )
        res_to = shell.bash(f'python3 "{spawner}" "{pid_file}"')
        assert res_to.startswith("exit=124\n")
        detached_pid = int(pid_file.read_text(encoding="utf-8").strip())
        time.sleep(0.05)
        with pytest.raises(ProcessLookupError):
            os.kill(detached_pid, 0)

    def test_wave7_ansi_stripped_before_stdout_byte_cap(self, tmp_path, monkeypatch):
        """_BoundedOutputBuffer and shell.bash strip ANSI CSI/OSC escapes before enforcing max_bytes."""
        # 1) Buffer unit check with mid-escape chunk boundaries
        buf = shell._BoundedOutputBuffer(360)
        colored_lines = "".join(
            f"\x1b[38;5;196m{{\"idx\":{i},\"status\":\"ok\"}}\x1b[0m\x1b]0;scan-{i}\x07\n"
            for i in range(12)
        ).encode("utf-8")
        # Plain sanitized payload is well under 360 bytes, while raw ANSI exceeds 550 bytes
        plain_expected = "".join(f'{{"idx":{i},"status":"ok"}}\n' for i in range(12))
        assert len(colored_lines) > 550
        assert len(plain_expected.encode("utf-8")) < 360
        pos = 0
        widths = (5, 7, 13, 19)
        idx = 0
        while pos < len(colored_lines):
            w = widths[idx % len(widths)]
            buf.append(colored_lines[pos : pos + w])
            pos += w
            idx += 1
        rendered, was_truncated = buf.render()
        assert rendered == plain_expected
        assert was_truncated is False
        assert "\x1b" not in rendered

        # 2) Full bash() run under tight QWEN_SHELL_MAX_OUTPUT_BYTES preserves colored output
        monkeypatch.setenv("QWEN_SHELL_CWD", str(tmp_path))
        monkeypatch.setenv("QWEN_SHELL_TIMEOUT", "10")
        monkeypatch.setenv("QWEN_SHELL_MAX_OUTPUT_BYTES", "500")
        emitter = tmp_path / "emit_ansi.py"
        emitter.write_text(
            "import sys\n"
            "data = ''.join(f'\\x1b[32mline_{i}\\x1b[0m\\n' for i in range(45))\n"
            "assert len(data.encode('utf-8')) > 650\n"
            "sys.stdout.write(data)\n",
            encoding="utf-8",
        )
        res = shell.bash(f'python3 "{emitter}"')
        assert res.startswith("exit=0\n")
        assert "[truncated" not in res
        assert "\x1b" not in res
        for i in range(45):
            assert f"line_{i}" in res
