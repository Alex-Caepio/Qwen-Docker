"""Bounded, UTF-8-safe MCP shell server running commands inside /data."""

from __future__ import annotations

import atexit
import math
import os
import resource
import selectors
import signal
import subprocess
import threading
import time
from mcp.server.fastmcp import FastMCP

from qwen_common import decode_utf8_bounded

app = FastMCP("shell")

DEFAULT_MAX_OUTPUT_BYTES = 12000
DEFAULT_SHELL_TIMEOUT = 300.0
KILL_GRACE_SECONDS = 5.0
SHELL_CWD = "/data"

# Virtual address space limits (RLIMIT_AS) break Go, Node/V8, and Rust
# virtual memory reservations; rely on Docker memory cgroups unless explicitly set.
DEFAULT_RLIMIT_AS: int | None = None
DEFAULT_RLIMIT_NPROC = 512
DEFAULT_RLIMIT_FSIZE = 256 * 1024 * 1024
DEFAULT_RLIMIT_NOFILE = 4096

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


def _parse_positive_int_env_or_none(name: str) -> int | None:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return None
    try:
        val = int(raw)
    except ValueError:
        return None
    return val if val > 0 else None


def _parse_positive_float_env_or_none(name: str) -> float | None:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    return val if (math.isfinite(val) and val > 0) else None


MAX_OUTPUT_BYTES = (
    _parse_positive_int_env_or_none("QWEN_SHELL_MAX_OUTPUT_BYTES")
    or DEFAULT_MAX_OUTPUT_BYTES
)
SHELL_TIMEOUT = (
    _parse_positive_float_env_or_none("QWEN_SHELL_TIMEOUT")
    or DEFAULT_SHELL_TIMEOUT
)


def _resolve_max_output_bytes() -> int:
    return (
        _parse_positive_int_env_or_none("QWEN_SHELL_MAX_OUTPUT_BYTES")
        or MAX_OUTPUT_BYTES
    )


def _resolve_shell_timeout() -> float:
    return (
        _parse_positive_float_env_or_none("QWEN_SHELL_TIMEOUT")
        or SHELL_TIMEOUT
    )


def _count_uid_tasks() -> int:
    """Best-effort count of live tasks owned by current UID on Linux /proc."""
    if not hasattr(os, "getuid"):
        return 0
    uid = os.getuid()
    total = 0
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if not entry.name.isdigit():
                    continue
                try:
                    if entry.stat(follow_symlinks=False).st_uid != uid:
                        continue
                    task_dir = os.path.join(entry.path, "task")
                    total += len(os.listdir(task_dir))
                except OSError:
                    continue
    except OSError:
        return 0
    return total


def _clamp_rlimit(
    res: int, desired: int, *, raise_soft: bool = False
) -> tuple[int, int] | None:
    try:
        cur_soft, cur_hard = resource.getrlimit(res)
    except (OSError, ValueError):
        return None
    if cur_hard == resource.RLIM_INFINITY:
        bound = desired
    else:
        bound = min(desired, cur_hard)
    if raise_soft or cur_soft == resource.RLIM_INFINITY or cur_soft >= bound:
        soft = bound
    else:
        soft = min(bound, cur_soft)
    # Lower hard bound (and clamp soft <= hard) to prevent unprivileged ulimit raising.
    return (soft, bound)


def _build_shell_rlimits() -> tuple[tuple[int, tuple[int, int]], ...]:
    """Build clamped (resource_const, (soft, hard)) limits for child bash processes."""
    as_limit = _parse_positive_int_env_or_none("QWEN_SHELL_RLIMIT_AS")
    if as_limit is None:
        as_limit = DEFAULT_RLIMIT_AS
    fsize_limit = _parse_positive_int_env_or_none("QWEN_SHELL_RLIMIT_FSIZE")
    if fsize_limit is None:
        fsize_limit = DEFAULT_RLIMIT_FSIZE
    nofile_limit = _parse_positive_int_env_or_none("QWEN_SHELL_RLIMIT_NOFILE")
    if nofile_limit is None:
        nofile_limit = DEFAULT_RLIMIT_NOFILE
    nproc_limit = _parse_positive_int_env_or_none("QWEN_SHELL_RLIMIT_NPROC")
    if nproc_limit is None and DEFAULT_RLIMIT_NPROC is not None:
        # On shared host UIDs (e.g. test runners), keep headroom above existing UID tasks.
        nproc_limit = max(DEFAULT_RLIMIT_NPROC, _count_uid_tasks() + 512)

    specs = (
        (getattr(resource, "RLIMIT_AS", None), as_limit, False),
        (getattr(resource, "RLIMIT_NPROC", None), nproc_limit, False),
        (getattr(resource, "RLIMIT_FSIZE", None), fsize_limit, False),
        (getattr(resource, "RLIMIT_NOFILE", None), nofile_limit, True),
    )
    out: list[tuple[int, tuple[int, int]]] = []
    for res, desired, raise_soft in specs:
        if res is None or desired is None or desired <= 0:
            continue
        pair = _clamp_rlimit(res, desired, raise_soft=raise_soft)
        if pair is not None:
            out.append((res, pair))
    return tuple(out)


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


def _pgid_alive(pgid: int | None) -> bool:
    if pgid is None or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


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
    """Terminate the entire child process group gracefully with SIGTERM, then SIGKILL."""
    if proc.poll() is not None and not _pgid_alive(pgid):
        return
    deadline = time.monotonic() + max(0.0, float(grace))
    if pgid is not None and pgid > 0:
        _kill_pgid(pgid, signal.SIGTERM)
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    if proc.poll() is None:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass

    while _pgid_alive(pgid) and time.monotonic() < deadline:
        time.sleep(0.02)

    if proc.poll() is None or _pgid_alive(pgid):
        if pgid is not None and pgid > 0:
            _kill_pgid(pgid, signal.SIGKILL)
        else:
            try:
                proc.kill()
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        kill_deadline = time.monotonic() + 0.25
        while _pgid_alive(pgid) and time.monotonic() < kill_deadline:
            time.sleep(0.01)


class _BoundedOutputBuffer:
    """Lock-safe bounded capture keeping head and tail slices when output exceeds max_bytes."""

    def __init__(self, max_bytes: int | None = None) -> None:
        resolved = _resolve_max_output_bytes() if max_bytes is None else max_bytes
        self._max_bytes = max(1, int(resolved))
        self._head_limit = self._max_bytes // 2
        self._tail_limit = self._max_bytes - self._head_limit
        self._lock = threading.Lock()
        self._head = bytearray()
        self._tail = bytearray()
        self._overflowed = False
        self.total_bytes = 0

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        with self._lock:
            self.total_bytes += len(chunk)
            if not self._overflowed:
                self._head.extend(chunk)
                if len(self._head) > self._max_bytes:
                    self._overflowed = True
                    if self._tail_limit > 0:
                        self._tail.extend(self._head[-self._tail_limit :])
                    del self._head[self._head_limit :]
            elif self._tail_limit > 0:
                self._tail.extend(chunk)
                if len(self._tail) > self._tail_limit:
                    del self._tail[: -self._tail_limit]

    def snapshot_bytes(self) -> tuple[bytes, bytes, bool, int]:
        with self._lock:
            return (
                bytes(self._head),
                bytes(self._tail),
                self._overflowed,
                self.total_bytes,
            )

    def render(self) -> tuple[str, bool]:
        head_raw, tail_raw, overflowed, total = self.snapshot_bytes()
        if not overflowed:
            return decode_utf8_bounded(head_raw, truncated=False), False

        head_text = decode_utf8_bounded(head_raw, truncated=True)
        # Skip up to 3 leading UTF-8 continuation bytes if tail_raw cut mid-char.
        start = 0
        while start < len(tail_raw) and start < 3 and (tail_raw[start] & 0xC0) == 0x80:
            start += 1
        tail_trimmed = tail_raw[start:]
        tail_text = decode_utf8_bounded(tail_trimmed, truncated=True)
        shown = len(head_raw) + len(tail_trimmed)
        marker = f"[truncated: shown {shown}/{total} bytes]"
        parts = [p for p in (head_text.rstrip("\n"), marker, tail_text.lstrip("\n")) if p]
        return "\n".join(parts), True


def _decode_chunk(chunk: bytes | str) -> bytes:
    return chunk if isinstance(chunk, bytes) else chunk.encode("utf-8", errors="replace")


def _pump_stream_to_buffer(stream, buf: _BoundedOutputBuffer) -> None:
    """Drain a Python file-like stream into a bounded output buffer."""
    read_fn = getattr(stream, "read1", None) or stream.read
    try:
        while True:
            chunk = read_fn(4096)
            if not chunk:
                break
            buf.append(_decode_chunk(chunk))
    except Exception:
        pass


def _drain_fd_nonblocking(fd: int, buf: _BoundedOutputBuffer) -> bool:
    """Drain currently buffered bytes from non-blocking fd; return True on EOF."""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except BlockingIOError:
            return False
        except OSError:
            return True
        if not chunk:
            return True
        buf.append(chunk)


def _start_pipe_reader(
    stream, buf: _BoundedOutputBuffer
) -> tuple[threading.Thread, callable]:
    """Start a cancellable stdout reader thread that never blocks proc.stdout.close()."""
    if stream is None:
        t = threading.Thread(target=lambda: None, daemon=True)
        t.start()
        return t, lambda: None

    try:
        stdout_fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        stdout_fd = None

    if stdout_fd is None:
        t = threading.Thread(
            target=_pump_stream_to_buffer, args=(stream, buf), daemon=True
        )
        t.start()
        return t, lambda: None

    stop_r, stop_w = os.pipe()
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stop_r, False)
    sel = selectors.DefaultSelector()
    sel.register(stdout_fd, selectors.EVENT_READ)
    sel.register(stop_r, selectors.EVENT_READ)
    stop_lock = threading.Lock()
    stop_closed = {"done": False}

    def _reader() -> None:
        try:
            while True:
                events = sel.select()
                stop_triggered = False
                for key, _ in events:
                    if key.fd == stdout_fd:
                        if _drain_fd_nonblocking(stdout_fd, buf):
                            return
                    elif key.fd == stop_r:
                        stop_triggered = True
                if stop_triggered:
                    _drain_fd_nonblocking(stdout_fd, buf)
                    return
        except Exception:
            pass
        finally:
            try:
                sel.close()
            except Exception:
                pass
            for fd in (stop_r,):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _stop() -> None:
        with stop_lock:
            if stop_closed["done"]:
                return
            stop_closed["done"] = True
            try:
                os.write(stop_w, b"x")
            except OSError:
                pass
            try:
                os.close(stop_w)
            except OSError:
                pass

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    return t, _stop


@app.tool()
def bash(command: str) -> str:
    """Run Bash in /data (default timeout 300s, configurable via QWEN_SHELL_TIMEOUT). Save large output to files."""
    if not isinstance(command, str):
        return "exit=2\nОшибка: команда должна быть строкой."
    if "\x00" in command:
        return "exit=2\nОшибка: команда содержит недопустимый нулевой байт (\\x00)."

    cwd = (os.getenv("QWEN_SHELL_CWD") or "").strip() or SHELL_CWD
    if not os.path.isdir(cwd):
        return f"exit=127\nОшибка: рабочий каталог не найден: {cwd}"

    timeout = _resolve_shell_timeout()

    rlimits = _build_shell_rlimits()

    def _apply_rlimits() -> None:
        for res, pair in rlimits:
            try:
                resource.setrlimit(res, pair)
            except (OSError, ValueError):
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
            preexec_fn=_apply_rlimits,
        )
    except OSError as exc:
        return f"exit=127\n{type(exc).__name__}: {exc}"

    pgid: int | None = None
    try:
        pgid = os.getpgid(proc.pid)
    except (OSError, TypeError, ValueError):
        pgid = None
    _register_pgid(pgid)

    out_buf = _BoundedOutputBuffer(_resolve_max_output_bytes())
    reader_thread, stop_reader = _start_pipe_reader(proc.stdout, out_buf)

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
        _terminate_process_group(proc, pgid, grace=0.5)
        reader_thread.join(timeout=0.2)
        if reader_thread.is_alive():
            stop_reader()
            reader_thread.join(timeout=1.0)
        else:
            stop_reader()
        if proc.stdout is not None and not reader_thread.is_alive():
            try:
                proc.stdout.close()
            except (OSError, ValueError):
                pass
        _unregister_pgid(pgid)

    text, _truncated = out_buf.render()
    if timed_out:
        timeout_str = f"{int(timeout)}s" if timeout == int(timeout) else f"{timeout:g}s"
        sep = "\n" if text and not text.endswith("\n") else ""
        text = f"{text}{sep}[timeout after {timeout_str}]"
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
