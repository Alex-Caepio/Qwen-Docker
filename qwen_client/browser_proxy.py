"""In-container asyncio HTTP/CONNECT proxy enforcing SSRF, DNS-pinning, and internal-port isolation."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
import contextlib
import ipaddress
import socket
import urllib.parse

from qwen_common import (
    BLOCKED_METADATA_HOSTS,
    SSRF_BLOCKED_CATEGORIES,
    connect_excluded_by_scope,
    is_metadata_host_or_ip,
    normalized_url_origin,
    parse_ip_literal,
    parse_scope_excluded_entries,
    parse_scope_target_entries,
    strip_host_brackets_and_zone,
    try_classify_ip_address,
    unwrap_ip_address,
    url_excluded_by_scope,
    url_in_scope_targets,
)
from qwen_client.scope_policy import (
    scope_has_active_exclusions,
    scope_has_active_targets,
)

_MAX_HEAD_BYTES = 65536
_CONNECT_TIMEOUT = 15.0
_HEAD_TIMEOUT = 15.0
_IO_TIMEOUT = 60.0
_RELAY_IDLE_TIMEOUT = 300.0
_RELAY_CHUNK_SIZE = 65536


async def _await_io(coro, timeout: float | None):
    """Await a stream coroutine with an optional timeout."""
    if timeout is not None and timeout > 0:
        return await asyncio.wait_for(coro, timeout=timeout)
    return await coro
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
    }
)


def _normalize_port_set(ports: Iterable[int]) -> set[int]:
    valid: set[int] = set()
    for raw in ports:
        if isinstance(raw, bool):
            continue
        try:
            port = int(raw)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            valid.add(port)
    return valid


def _parse_connect_authority(authority: str) -> tuple[str, int] | None:
    cleaned = authority.strip()
    if (
        not cleaned
        or "://" in cleaned
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
        or any(ch in cleaned for ch in ("/", "?", "#", "@", "\\"))
    ):
        return None
    try:
        parsed = urllib.parse.urlsplit(f"//{cleaned}")
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname or ""
    if not host or port is None or port < 1 or port > 65535:
        return None
    return host, port


def _http_error_response(status: int, reason: str, body: str) -> bytes:
    payload = body.encode("utf-8", errors="replace")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    return head + payload


def _canonical_host(host: str) -> str:
    """Return canonical lowercase hostname or unwrapped IP string for proxy target comparisons."""
    norm_host = strip_host_brackets_and_zone(host)
    lit = parse_ip_literal(norm_host)
    return str(unwrap_ip_address(lit[0])) if lit is not None else norm_host


def _validate_http_host_header(
    host_values: list[str], target_host: str, target_port: int
) -> tuple[int, str, str] | None:
    """Ensure plain HTTP Host header is unique, valid, and matches the request-target host/port."""
    if not host_values:
        return None
    if len(host_values) > 1:
        return (400, "Bad Request", "Duplicate Host header")
    token = host_values[0].strip()
    if (
        not token
        or "://" in token
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in token)
        or any(ch in token for ch in ("/", "?", "#", "@", ","))
    ):
        return (400, "Bad Request", "Invalid Host header")
    try:
        parsed_hdr = urllib.parse.urlsplit(f"//{token}")
        hdr_port = parsed_hdr.port
    except ValueError:
        return (400, "Bad Request", "Invalid Host header port")
    hdr_host = parsed_hdr.hostname or ""
    if not hdr_host or _canonical_host(hdr_host) != _canonical_host(target_host):
        return (403, "Forbidden", "Host header does not match request target")
    if hdr_port is not None and hdr_port != target_port:
        return (403, "Forbidden", "Host header port does not match request target")
    return None


class BrowserFilterProxy:
    """Local HTTP/CONNECT proxy that blocks SSRF targets, obfuscated IPs, DNS rebinding, and internal ports."""

    def __init__(
        self,
        *,
        blocked_loopback_ports: Iterable[int] = (),
        host: str = "127.0.0.1",
        port: int = 0,
        scope_reader: Callable[[], str] | None = None,
        head_timeout: float | None = _HEAD_TIMEOUT,
        io_timeout: float | None = _IO_TIMEOUT,
        relay_idle_timeout: float | None = _RELAY_IDLE_TIMEOUT,
    ) -> None:
        self._host = host
        self._requested_port = int(port)
        self.port: int = 0
        self._blocked_loopback_ports: set[int] = _normalize_port_set(blocked_loopback_ports)
        self._scope_reader = scope_reader
        self._head_timeout: float | None = None if head_timeout is None else float(head_timeout)
        self._io_timeout: float | None = None if io_timeout is None else float(io_timeout)
        self._relay_idle_timeout: float | None = (
            None if relay_idle_timeout is None else float(relay_idle_timeout)
        )
        self._server: asyncio.AbstractServer | None = None
        self._client_tasks: set[asyncio.Task] = set()

    def _check_scope_target(
        self,
        *,
        parsed_url: urllib.parse.SplitResult | None = None,
        connect_host: str = "",
        connect_port: int = 0,
    ) -> str | None:
        """Enforce active SCOPE.md target allowlist for HTTP requests and CONNECT tunnels."""
        if self._scope_reader is None:
            return None
        try:
            scope_text = self._scope_reader() or ""
        except Exception as exc:
            return f"Blocked by SCOPE.md policy error: {exc}"
        if scope_has_active_targets(scope_text):
            entries = parse_scope_target_entries(scope_text)
            if not entries:
                return "Blocked by SCOPE.md: active target policy has no valid target entries"
            if parsed_url is not None:
                if not url_in_scope_targets(parsed_url, entries, check_query=True):
                    return "Blocked by SCOPE.md: request URL is outside allowed targets"
            else:
                canon_target = _canonical_host(connect_host)
                if not any(
                    canon_target == normalized_url_origin(entry)[1]
                    and int(connect_port) == normalized_url_origin(entry)[2]
                    for entry in entries
                ):
                    return "Blocked by SCOPE.md: CONNECT target is outside allowed targets"
        if scope_has_active_exclusions(scope_text):
            excluded = parse_scope_excluded_entries(scope_text)
            if not excluded:
                return "Blocked by SCOPE.md: active exclusion policy has no valid target entries"
            if parsed_url is not None:
                if url_excluded_by_scope(parsed_url, excluded, active_section=True):
                    return "Blocked by SCOPE.md: request URL is excluded by SCOPE.md"
            elif connect_excluded_by_scope(
                connect_host, connect_port, excluded, active_section=True
            ):
                return "Blocked by SCOPE.md: CONNECT target is excluded by SCOPE.md"
        return None

    @property
    def blocked_loopback_ports(self) -> frozenset[int]:
        """Return currently blocked loopback port numbers."""
        return frozenset(self._blocked_loopback_ports)

    async def start(self) -> int:
        """Bind and start the local asyncio proxy server, returning the bound TCP port."""
        if self._server is not None:
            return self.port
        self._server = await asyncio.start_server(
            self._spawn_client_handler,
            self._host,
            self._requested_port,
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        self._blocked_loopback_ports.add(self.port)
        return self.port

    async def aclose(self) -> None:
        """Stop accepting new connections and close active relay tasks."""
        srv = self._server
        self._server = None
        if srv is not None:
            srv.close()
            if hasattr(srv, "close_clients"):
                srv.close_clients()
        tasks = [task for task in self._client_tasks if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=1.0)
            if pending:
                if srv is not None and hasattr(srv, "abort_clients"):
                    srv.abort_clients()
                for task in pending:
                    task.cancel()
                await asyncio.wait(pending, timeout=0.5)
        self._client_tasks.clear()
        if srv is not None:
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=1.0)
            except asyncio.TimeoutError:
                if hasattr(srv, "abort_clients"):
                    srv.abort_clients()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(srv.wait_closed(), timeout=0.5)
            except Exception:
                pass

    def _validate_host_precheck(self, raw_host: str, port: int) -> tuple[str | None, str | None, int]:
        if port < 1 or port > 65535:
            return None, "Invalid target port.", 400
        cleaned = str(raw_host or "").strip()
        if not cleaned or "%" in cleaned:
            return None, "Invalid or zone-scoped target host blocked.", 403
        norm_host = strip_host_brackets_and_zone(cleaned)
        if not norm_host:
            return None, "Empty target host blocked.", 403
        if norm_host in BLOCKED_METADATA_HOSTS or norm_host.endswith(
            (".metadata.google.internal", ".metadata.goog")
        ):
            return None, f"Metadata host {norm_host} blocked by SSRF policy.", 403
        return norm_host, None, 200

    def _validate_ip_obj(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int
    ) -> str | None:
        ip_str = str(ip_obj)
        if is_metadata_host_or_ip(ip_str):
            return f"Metadata/blocked IP {ip_str} rejected by SSRF policy."
        classified = try_classify_ip_address(ip_str)
        if classified is None:
            return f"Invalid IP address {ip_str} rejected."
        category, norm_ip = classified
        if category in SSRF_BLOCKED_CATEGORIES:
            return f"Target IP {norm_ip} ({category}) blocked by SSRF policy."
        if category == "loopback" and port in self._blocked_loopback_ports:
            return f"Loopback port {port} blocked by internal service protection."
        if category not in ("public", "private", "loopback"):
            return f"Target IP {norm_ip} ({category}) blocked by SSRF policy."
        return None

    def _validate_addrinfos(
        self, infos: list, port: int
    ) -> tuple[list[str], str | None, int]:
        if not infos:
            return [], "DNS resolution returned no addresses.", 502
        validated_ips: list[str] = []
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4] if len(info) >= 5 else None
            if not isinstance(sockaddr, tuple) or not sockaddr:
                continue
            raw_ip = str(sockaddr[0])
            if "%" in raw_ip:
                return [], "Zone-scoped resolved IP blocked.", 403
            lit = parse_ip_literal(raw_ip)
            if lit is None or not lit[1]:
                return [], f"Invalid resolved IP {raw_ip!r} blocked.", 403
            ip_obj = unwrap_ip_address(lit[0])
            err = self._validate_ip_obj(ip_obj, port)
            if err is not None:
                return [], err, 403
            ip_text = str(ip_obj)
            if ip_text not in seen:
                seen.add(ip_text)
                validated_ips.append(ip_text)
        if not validated_ips:
            return [], "DNS resolution returned no usable addresses.", 502
        return validated_ips, None, 200

    def resolve_and_validate_target(
        self, host: str, port: int
    ) -> tuple[str | None, str | None]:
        """Synchronously validate and DNS-pin host:port, returning (pinned_ip, error_msg)."""
        norm_host, pre_err, _status = self._validate_host_precheck(host, port)
        if pre_err is not None or norm_host is None:
            return None, pre_err or "Blocked target."
        lit = parse_ip_literal(host)
        if lit is not None:
            if not lit[1]:
                return None, f"Obfuscated IP literal {host!r} blocked by SSRF policy."
            ip_obj = unwrap_ip_address(lit[0])
            err = self._validate_ip_obj(ip_obj, port)
            return (None, err) if err is not None else (str(ip_obj), None)
        try:
            infos = socket.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return None, f"DNS resolution failed: {exc}"
        ips, err, _status = self._validate_addrinfos(infos, port)
        if err is not None or not ips:
            return None, err or "DNS resolution failed."
        return ips[0], None

    async def _aresolve_and_validate_target(
        self, host: str, port: int
    ) -> tuple[list[str], str | None, int]:
        norm_host, pre_err, status = self._validate_host_precheck(host, port)
        if pre_err is not None or norm_host is None:
            return [], pre_err or "Blocked target.", status
        lit = parse_ip_literal(host)
        if lit is not None:
            if not lit[1]:
                return [], f"Obfuscated IP literal {host!r} blocked by SSRF policy.", 403
            ip_obj = unwrap_ip_address(lit[0])
            err = self._validate_ip_obj(ip_obj, port)
            if err is not None:
                return [], err, 403
            return [str(ip_obj)], None, 200
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return [], f"DNS resolution failed: {exc}", 502
        return self._validate_addrinfos(infos, port)

    async def _open_pinned_connection(
        self, pinned_ips: list[str], port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        last_exc: Exception | None = None
        for ip_str in pinned_ips:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(ip_str, port),
                    timeout=_CONNECT_TIMEOUT,
                )
            except Exception as exc:
                last_exc = exc
        raise last_exc or OSError("Unable to connect to validated target IP")

    def _spawn_client_handler(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_client(client_reader, client_writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    @staticmethod
    async def _read_http_head(
        reader: asyncio.StreamReader,
        *,
        timeout: float | None = _HEAD_TIMEOUT,
    ) -> tuple[bytes, bytes] | None:
        buf = bytearray()
        has_deadline = timeout is not None and timeout > 0
        deadline = (asyncio.get_running_loop().time() + timeout) if has_deadline else 0.0
        while True:
            idx = buf.find(b"\r\n\r\n")
            if idx != -1:
                return bytes(buf[:idx]), bytes(buf[idx + 4 :])
            if len(buf) >= _MAX_HEAD_BYTES:
                raise ValueError("HTTP request header too large")
            read_timeout: float | None = None
            if has_deadline:
                read_timeout = deadline - asyncio.get_running_loop().time()
                if read_timeout <= 0:
                    raise asyncio.TimeoutError()
            chunk = await _await_io(
                reader.read(min(4096, _MAX_HEAD_BYTES - len(buf))),
                read_timeout,
            )
            if not chunk:
                return None
            buf.extend(chunk)

    @staticmethod
    def _close_writer(writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        with contextlib.suppress(Exception):
            if not writer.is_closing():
                writer.close()

    @classmethod
    async def _send_error_and_close(
        cls,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: str,
    ) -> None:
        with contextlib.suppress(Exception):
            writer.write(_http_error_response(status, reason, body))
            await asyncio.wait_for(writer.drain(), timeout=5.0)
        cls._close_writer(writer)

    @staticmethod
    async def _pipe_stream(
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        *,
        idle_timeout: float | None = _RELAY_IDLE_TIMEOUT,
    ) -> None:
        cancelled = False
        try:
            while True:
                data = await _await_io(src.read(_RELAY_CHUNK_SIZE), idle_timeout)
                if not data:
                    break
                dst.write(data)
                await _await_io(dst.drain(), idle_timeout)
        except asyncio.CancelledError:
            cancelled = True
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            if not cancelled:
                with contextlib.suppress(Exception):
                    if dst.can_write_eof() and not dst.is_closing():
                        dst.write_eof()

    async def _relay_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        *,
        initial_to_upstream: bytes = b"",
    ) -> None:
        t_c2u: asyncio.Task[None] | None = None
        t_u2c: asyncio.Task[None] | None = None
        try:
            if initial_to_upstream:
                up_writer.write(initial_to_upstream)
                await _await_io(up_writer.drain(), self._io_timeout)
            t_c2u = asyncio.create_task(
                self._pipe_stream(
                    client_reader, up_writer, idle_timeout=self._relay_idle_timeout
                )
            )
            t_u2c = asyncio.create_task(
                self._pipe_stream(
                    up_reader, client_writer, idle_timeout=self._relay_idle_timeout
                )
            )
            await asyncio.wait({t_c2u, t_u2c}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in (t_c2u, t_u2c):
                if t is not None and not t.done():
                    t.cancel()
            self._close_writer(up_writer)
            self._close_writer(client_writer)
            relay_tasks = [t for t in (t_c2u, t_u2c) if t is not None]
            if relay_tasks:
                with contextlib.suppress(Exception):
                    await asyncio.gather(*relay_tasks, return_exceptions=True)

    @staticmethod
    async def _forward_content_length(
        client_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        remainder: bytes,
        content_length: int,
        *,
        timeout: float | None = _IO_TIMEOUT,
    ) -> None:
        if content_length <= 0:
            return
        sent = 0
        if remainder:
            take = remainder[:content_length]
            up_writer.write(take)
            await _await_io(up_writer.drain(), timeout)
            sent = len(take)
        while sent < content_length:
            chunk = await _await_io(
                client_reader.read(min(_RELAY_CHUNK_SIZE, content_length - sent)),
                timeout,
            )
            if not chunk:
                break
            up_writer.write(chunk)
            await _await_io(up_writer.drain(), timeout)
            sent += len(chunk)

    @staticmethod
    async def _forward_chunked_body(
        client_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
        remainder: bytes,
        *,
        timeout: float | None = _IO_TIMEOUT,
    ) -> None:
        buf = bytearray(remainder)

        async def _fill(min_bytes: int = 1) -> bool:
            while len(buf) < min_bytes:
                more = await _await_io(client_reader.read(_RELAY_CHUNK_SIZE), timeout)
                if not more:
                    return False
                buf.extend(more)
            return True

        while True:
            while True:
                eol = buf.find(b"\r\n")
                if eol != -1:
                    break
                if len(buf) > _MAX_HEAD_BYTES or not await _fill(len(buf) + 1):
                    if buf:
                        up_writer.write(bytes(buf))
                        await _await_io(up_writer.drain(), timeout)
                    return
            size_line = bytes(buf[: eol + 2])
            del buf[: eol + 2]
            up_writer.write(size_line)
            size_token = size_line.split(b";", 1)[0].strip()
            try:
                chunk_len = int(size_token, 16)
            except ValueError:
                await _await_io(up_writer.drain(), timeout)
                return
            if chunk_len == 0:
                while True:
                    if buf.startswith(b"\r\n"):
                        up_writer.write(b"\r\n")
                        del buf[:2]
                        await _await_io(up_writer.drain(), timeout)
                        return
                    end_trail = buf.find(b"\r\n\r\n")
                    if end_trail != -1:
                        up_writer.write(bytes(buf[: end_trail + 4]))
                        del buf[: end_trail + 4]
                        await _await_io(up_writer.drain(), timeout)
                        return
                    if not await _fill(len(buf) + 1):
                        if buf:
                            up_writer.write(bytes(buf))
                        await _await_io(up_writer.drain(), timeout)
                        return
            need = chunk_len + 2
            while len(buf) < need:
                if not await _fill(need):
                    if buf:
                        up_writer.write(bytes(buf))
                        await _await_io(up_writer.drain(), timeout)
                    return
            up_writer.write(bytes(buf[:need]))
            del buf[:need]
            await _await_io(up_writer.drain(), timeout)

    async def _handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            try:
                head_pair = await self._read_http_head(
                    client_reader, timeout=self._head_timeout
                )
            except asyncio.TimeoutError:
                await self._send_error_and_close(
                    client_writer, 408, "Request Timeout", "Timed out reading HTTP request headers"
                )
                return
            except ValueError as exc:
                await self._send_error_and_close(client_writer, 400, "Bad Request", str(exc))
                return
            if head_pair is None:
                self._close_writer(client_writer)
                return

            raw_head, remainder = head_pair
            try:
                head_text = raw_head.decode("latin-1")
            except UnicodeDecodeError:
                await self._send_error_and_close(client_writer, 400, "Bad Request", "Malformed header")
                return

            lines = head_text.split("\r\n")
            req_parts = lines[0].split()
            if len(req_parts) != 3:
                await self._send_error_and_close(client_writer, 400, "Bad Request", "Invalid request line")
                return
            method, req_target, http_ver = req_parts
            if not http_ver.startswith("HTTP/1."):
                await self._send_error_and_close(client_writer, 400, "Bad Request", "Unsupported HTTP version")
                return

            headers: list[tuple[str, str]] = []
            for hline in lines[1:]:
                if not hline or ":" not in hline:
                    await self._send_error_and_close(client_writer, 400, "Bad Request", "Malformed header line")
                    return
                k, v = hline.split(":", 1)
                headers.append((k.strip(), v.strip()))

            if method.upper() == "CONNECT":
                await self._handle_connect(req_target, client_reader, client_writer)
                return

            await self._handle_http_request(
                method,
                req_target,
                headers,
                remainder,
                client_reader,
                client_writer,
            )
        except asyncio.CancelledError:
            self._close_writer(up_writer)
            self._close_writer(client_writer)
            raise
        except Exception:
            self._close_writer(up_writer)
            self._close_writer(client_writer)

    async def _handle_connect(
        self,
        req_target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = _parse_connect_authority(req_target)
        if parsed is None:
            await self._send_error_and_close(client_writer, 400, "Bad Request", "Invalid CONNECT authority")
            return
        host, port = parsed
        scope_err = self._check_scope_target(connect_host=host, connect_port=port)
        if scope_err is not None:
            await self._send_error_and_close(client_writer, 403, "Forbidden", scope_err)
            return
        pinned_ips, err, status = await self._aresolve_and_validate_target(host, port)
        if err is not None or not pinned_ips:
            reason = "Forbidden" if status == 403 else "Bad Gateway"
            await self._send_error_and_close(client_writer, status, reason, err or "Blocked")
            return
        try:
            up_reader, up_writer = await self._open_pinned_connection(pinned_ips, port)
        except Exception as exc:
            await self._send_error_and_close(client_writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}")
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await _await_io(client_writer.drain(), self._io_timeout)
            await self._relay_bidirectional(client_reader, client_writer, up_reader, up_writer)
        finally:
            self._close_writer(up_writer)
            self._close_writer(client_writer)

    async def _handle_http_request(
        self,
        method: str,
        req_target: str,
        headers: list[tuple[str, str]],
        remainder: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in req_target):
            await self._send_error_and_close(client_writer, 400, "Bad Request", "Invalid request target")
            return
        try:
            parsed = urllib.parse.urlsplit(req_target)
            port = parsed.port if parsed.port is not None else 80
        except ValueError:
            await self._send_error_and_close(client_writer, 400, "Bad Request", "Malformed URL")
            return
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            await self._send_error_and_close(
                client_writer, 403, "Forbidden", "Only plain http:// proxy requests are allowed"
            )
            return
        if parsed.username is not None or parsed.password is not None:
            await self._send_error_and_close(
                client_writer, 403, "Forbidden", "URL credentials are not allowed"
            )
            return

        host = parsed.hostname
        host_err = _validate_http_host_header(
            [value for name, value in headers if name.lower() == "host"],
            host,
            port,
        )
        if host_err is not None:
            st, reason, msg = host_err
            await self._send_error_and_close(client_writer, st, reason, msg)
            return
        scope_err = self._check_scope_target(parsed_url=parsed)
        if scope_err is not None:
            await self._send_error_and_close(client_writer, 403, "Forbidden", scope_err)
            return
        pinned_ips, err, status = await self._aresolve_and_validate_target(host, port)
        if err is not None or not pinned_ips:
            reason = "Forbidden" if status == 403 else "Bad Gateway"
            await self._send_error_and_close(client_writer, status, reason, err or "Blocked")
            return

        conn_tokens: set[str] = set()
        upgrade_val: str | None = None
        content_length: int | None = None
        is_chunked = False
        forward_headers: list[tuple[str, str]] = []

        for name, value in headers:
            low = name.lower()
            if low == "connection":
                conn_tokens.update(tok.strip().lower() for tok in value.split(",") if tok.strip())
                continue
            if low == "upgrade":
                upgrade_val = value
                continue
            if low in _HOP_BY_HOP_HEADERS:
                continue
            if low == "content-length":
                try:
                    cl_val = int(value)
                except ValueError:
                    await self._send_error_and_close(client_writer, 400, "Bad Request", "Invalid Content-Length")
                    return
                if cl_val < 0 or (content_length is not None and content_length != cl_val):
                    await self._send_error_and_close(client_writer, 400, "Bad Request", "Conflicting Content-Length")
                    return
                content_length = cl_val
            if low == "transfer-encoding" and "chunked" in value.lower():
                is_chunked = True
            forward_headers.append((name, value))

        if is_chunked and content_length is not None:
            await self._send_error_and_close(
                client_writer, 400, "Bad Request", "Conflicting Transfer-Encoding and Content-Length"
            )
            return

        is_upgrade = upgrade_val is not None and "upgrade" in conn_tokens
        if is_upgrade:
            forward_headers.append(("Connection", "Upgrade"))
            forward_headers.append(("Upgrade", upgrade_val))
        else:
            forward_headers.append(("Connection", "close"))

        path = parsed.path or "/"
        origin_target = f"{path}?{parsed.query}" if parsed.query else path
        out_head = bytearray(f"{method} {origin_target} HTTP/1.1\r\n".encode("latin-1"))
        for k, v in forward_headers:
            out_head.extend(f"{k}: {v}\r\n".encode("latin-1"))
        out_head.extend(b"\r\n")

        try:
            up_reader, up_writer = await self._open_pinned_connection(pinned_ips, port)
        except Exception as exc:
            await self._send_error_and_close(client_writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}")
            return

        if is_upgrade:
            try:
                up_writer.write(bytes(out_head))
                await _await_io(up_writer.drain(), self._io_timeout)
                await self._relay_bidirectional(
                    client_reader,
                    client_writer,
                    up_reader,
                    up_writer,
                    initial_to_upstream=remainder,
                )
            except asyncio.TimeoutError:
                await self._send_error_and_close(
                    client_writer,
                    504,
                    "Gateway Timeout",
                    "Timed out writing upstream upgrade request",
                )
            finally:
                self._close_writer(up_writer)
                self._close_writer(client_writer)
            return

        sent_any_resp = False
        try:
            up_writer.write(bytes(out_head))
            await _await_io(up_writer.drain(), self._io_timeout)
            if content_length is not None:
                await self._forward_content_length(
                    client_reader,
                    up_writer,
                    remainder,
                    content_length,
                    timeout=self._io_timeout,
                )
            elif is_chunked:
                await self._forward_chunked_body(
                    client_reader, up_writer, remainder, timeout=self._io_timeout
                )

            while True:
                chunk = await _await_io(
                    up_reader.read(_RELAY_CHUNK_SIZE), self._io_timeout
                )
                if not chunk:
                    break
                sent_any_resp = True
                client_writer.write(chunk)
                await _await_io(client_writer.drain(), self._io_timeout)
        except asyncio.TimeoutError:
            if not sent_any_resp:
                await self._send_error_and_close(
                    client_writer,
                    504,
                    "Gateway Timeout",
                    "Timed out waiting for upstream HTTP response",
                )
        except Exception:
            pass
        finally:
            self._close_writer(up_writer)
            self._close_writer(client_writer)


__all__ = ["BrowserFilterProxy"]
