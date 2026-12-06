"""Bounded, UTF-8-safe MCP shell server running commands inside /data."""

from __future__ import annotations

import atexit
import math
import os
import signal
import subprocess
import threading
from mcp.server.fastmcp import FastMCP

from qwen_common import decode_utf8_bounded

app = FastMCP("shell")

MAX_OUTPUT_BYTES = 3500
SHELL_TIMEOUT = 120.0
KILL_GRACE_SECONDS = 5.0
SHELL_CWD = "/data"

_ACTIVE_PGIDS_LOCK = threading.Lock()
_ACTIVE_PGIDS: set[int] = set()
_ACTIVE_PGIDS_SNAPSHOT: tuple[int, ...] = ()

_SAFE_SHELL_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "TMPDIR",
    "USER",
    "LOGNAME",
)


def _build_shell_env() -> dict[str, str]:
    """Return a strict minimal environment allowlist for child bash processes."""
    env = {
        key: os.environ[key]
        for key in _SAFE_SHELL_ENV_KEYS
        if key in os.environ
    }
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    return env


def _register_pgid(pgid: int | None) -> None:
    global _ACTIVE_PGIDS_SNAPSHOT
    if pgid is not None and pgid > 0:
        with _ACTIVE_PGIDS_LOCK:
            _ACTIVE_PGIDS.add(pgid)
            _ACTIVE_PGIDS_SNAPSHOT = tuple(_ACTIVE_PGIDS)


def _unregister_pgid(pgid: int | None) -> None:
    global _ACTIVE_PGIDS_SNAPSHOT
    if pgid is not None and pgid > 0:
        with _ACTIVE_PGIDS_LOCK:
            _ACTIVE_PGIDS.discard(pgid)
            _ACTIVE_PGIDS_SNAPSHOT = tuple(_ACTIVE_PGIDS)


def _kill_pgid(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _kill_all_active_pgids() -> None:
    # Read immutable tuple snapshot without acquiring _ACTIVE_PGIDS_LOCK so
    # invocation inside a POSIX signal handler cannot self-deadlock.
    for pgid in _ACTIVE_PGIDS_SNAPSHOT:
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
            if math.isfinite(parsed_timeout) and parsed_timeout > 0:
                timeout = parsed_timeout
        except ValueError:
            pass

    try:
        proc = subprocess.Popen(
            ["bash", "-c", command],
            cwd=cwd,
            env=_build_shell_env(),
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

    buf_lock = threading.Lock()
    chunks: list[bytes] = []
    captured = 0
    total_bytes = 0

    def _reader() -> None:
        nonlocal captured, total_bytes
        stream = proc.stdout
        if stream is None:
            return
        read_fn = getattr(stream, "read1", None) or stream.read
        try:
            while True:
                chunk = read_fn(4096)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                with buf_lock:
                    total_bytes += len(chunk)
                    if captured < MAX_OUTPUT_BYTES:
                        take = chunk[: MAX_OUTPUT_BYTES - captured]
                        chunks.append(take)
                        captured += len(take)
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
        if proc.stdout is not None and not reader_thread.is_alive():
            try:
                proc.stdout.close()
            except (OSError, ValueError):
                pass
        if proc.poll() is None:
            _terminate_process_group(proc, pgid, grace=1.0)
        _unregister_pgid(pgid)

    with buf_lock:
        raw_bytes = b"".join(chunks)
        observed_total = total_bytes
    truncated = observed_total > len(raw_bytes)
    text = decode_utf8_bounded(raw_bytes, truncated=truncated)

    suffix_parts: list[str] = []
    if truncated:
        suffix_parts.append(f"[truncated: shown {len(raw_bytes)}/{observed_total} bytes]")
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
