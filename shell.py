"""Bounded, UTF-8-safe MCP shell server running commands inside /data."""

from __future__ import annotations

import atexit
import os
import signal
import subprocess
import threading
from mcp.server.fastmcp import FastMCP

app = FastMCP("shell")

MAX_OUTPUT_BYTES = 3500
SHELL_TIMEOUT = 120.0
KILL_GRACE_SECONDS = 5.0
SHELL_CWD = "/data"

_ACTIVE_PGIDS_LOCK = threading.Lock()
_ACTIVE_PGIDS: set[int] = set()


def decode_utf8_bounded(data: bytes, *, truncated: bool = False) -> str:
    """Decode UTF-8 bytes without splitting an incomplete trailing multi-byte char."""
    if not data:
        return ""
    buf = data
    if truncated:
        n = len(buf)
        idx = n - 1
        cont = 0
        while idx >= 0 and cont < 3 and (buf[idx] & 0xC0) == 0x80:
            idx -= 1
            cont += 1
        if idx >= 0:
            lead = buf[idx]
            expected = 1
            if 0xC2 <= lead <= 0xDF:
                expected = 2
            elif 0xE0 <= lead <= 0xEF:
                expected = 3
            elif 0xF0 <= lead <= 0xF4:
                expected = 4
            if expected > 1 and (n - idx) < expected:
                buf = buf[:idx]
    return buf.decode("utf-8", errors="replace")


def _register_pgid(pgid: int | None) -> None:
    if pgid is not None and pgid > 0:
        with _ACTIVE_PGIDS_LOCK:
            _ACTIVE_PGIDS.add(pgid)


def _unregister_pgid(pgid: int | None) -> None:
    if pgid is not None and pgid > 0:
        with _ACTIVE_PGIDS_LOCK:
            _ACTIVE_PGIDS.discard(pgid)


def _kill_pgid(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _kill_all_active_pgids() -> None:
    with _ACTIVE_PGIDS_LOCK:
        pgids = list(_ACTIVE_PGIDS)
    for pgid in pgids:
        _kill_pgid(pgid, signal.SIGKILL)


atexit.register(_kill_all_active_pgids)


def _terminate_process_group(
    proc: subprocess.Popen,
    pgid: int | None,
    *,
    grace: float = KILL_GRACE_SECONDS,
) -> None:
    """Terminate the child process group gracefully with SIGTERM, then SIGKILL."""
    if proc.poll() is not None:
        return
    if pgid is not None and pgid > 0:
        _kill_pgid(pgid, signal.SIGTERM)
    else:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    if pgid is not None and pgid > 0:
        _kill_pgid(pgid, signal.SIGKILL)
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _read_bounded(stream, max_bytes: int) -> tuple[bytes, int]:
    """Read up to max_bytes in memory while draining remaining output to avoid OOM."""
    if stream is None:
        return b"", 0
    chunks: list[bytes] = []
    captured = 0
    total = 0
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        total += len(chunk)
        if captured < max_bytes:
            take = chunk[: max_bytes - captured]
            chunks.append(take)
            captured += len(take)
    return b"".join(chunks), total


@app.tool()
def bash(command: str) -> str:
    """Run Bash in /data, timeout 120 seconds. Save large output to files."""
    if not isinstance(command, str):
        return "exit=2\nОшибка: команда должна быть строкой."
    if "\x00" in command:
        return "exit=2\nОшибка: команда содержит недопустимый нулевой байт (\\x00)."

    cwd = os.getenv("QWEN_SHELL_CWD") or SHELL_CWD
    timeout = SHELL_TIMEOUT
    raw_timeout = (os.getenv("QWEN_SHELL_TIMEOUT") or "").strip()
    if raw_timeout:
        try:
            parsed_timeout = float(raw_timeout)
            if parsed_timeout > 0:
                timeout = parsed_timeout
        except ValueError:
            pass

    try:
        proc = subprocess.Popen(
            ["bash", "-c", command],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        return f"exit=127\n{type(exc).__name__}: {exc}"

    pgid: int | None = None
    try:
        pgid = os.getpgid(proc.pid)
    except (OSError, TypeError, ValueError):
        pgid = None
    _register_pgid(pgid)

    captured_box: list[bytes] = [b""]
    total_box: list[int] = [0]

    def _reader() -> None:
        try:
            data, total = _read_bounded(proc.stdout, MAX_OUTPUT_BYTES)
            captured_box[0] = data
            total_box[0] = total
        except Exception:
            pass

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process_group(proc, pgid)
        returncode = 124
    except BaseException:
        _terminate_process_group(proc, pgid, grace=1.0)
        raise
    finally:
        reader_thread.join(timeout=1.0)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.poll() is None:
            _terminate_process_group(proc, pgid, grace=1.0)
        _unregister_pgid(pgid)

    raw_bytes = captured_box[0]
    total_bytes = total_box[0]
    truncated = total_bytes > len(raw_bytes)
    text = decode_utf8_bounded(raw_bytes, truncated=truncated)

    suffix_parts: list[str] = []
    if truncated:
        suffix_parts.append(f"[truncated: shown {len(raw_bytes)}/{total_bytes} bytes]")
    if timed_out:
        suffix_parts.append(f"[timeout after {int(timeout)}s]")

    if suffix_parts:
        sep = "\n" if text and not text.endswith("\n") else ""
        text = f"{text}{sep}" + " ".join(suffix_parts)
    return f"exit={returncode}\n{text}"


def main() -> None:
    """Run the FastMCP shell server with signal-safe process-group cleanup."""
    def _on_signal(_signum, _frame):
        _kill_all_active_pgids()
        raise SystemExit(128 + _signum)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (OSError, ValueError):
            pass

    try:
        app.run()
    finally:
        _kill_all_active_pgids()


if __name__ == "__main__":
    main()
