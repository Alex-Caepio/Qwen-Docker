"""WebSocket framing, CSWSH header checks, and RFB input-gating VNC Unix-socket proxy."""

from __future__ import annotations

import base64
import binascii
import hashlib
import select
import socket
import struct
import time

from .constants import MAX_BROWSER_WS_CLIENTS, MAX_WS_FRAME_BYTES, SECURITY_HEADERS

_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_MAGIC_GUID = _WS_MAGIC_GUID


class WsProtocolError(Exception):
    """RFC 6455 or RFB framing error carrying WebSocket close code and reason."""

    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


_WsProtocolError = WsProtocolError


class RfbClientGate:
    """Incremental RFB 3.x client->server parser gating input messages behind browser_takeover."""

    def __init__(self, max_buffer_bytes: int = MAX_WS_FRAME_BYTES) -> None:
        self._buf = bytearray()
        self._max_buffer_bytes = max_buffer_bytes
        self._stage = "version"

    def feed(self, data: bytes, *, allow_input) -> bytes:
        if not data:
            return b""
        if len(self._buf) + len(data) > self._max_buffer_bytes:
            raise WsProtocolError(1009, "RFB message exceeds limit")
        self._buf.extend(data)
        out = bytearray()

        while self._buf:
            if self._stage == "version":
                if len(self._buf) < 12:
                    break
                ver = bytes(self._buf[:12])
                if (
                    ver[:4] != b"RFB "
                    or ver[7:8] != b"."
                    or ver[11:12] != b"\n"
                    or not ver[4:7].isdigit()
                    or not ver[8:11].isdigit()
                ):
                    raise WsProtocolError(1002, "Invalid RFB protocol version")
                major = int(ver[4:7])
                minor = int(ver[8:11])
                if major != 3:
                    raise WsProtocolError(1002, "Unsupported RFB protocol version")
                del self._buf[:12]
                out.extend(ver)
                self._stage = "security_choice" if (major, minor) >= (3, 7) else "client_init"
                continue

            if self._stage == "security_choice":
                sec_type = self._buf[0]
                if sec_type == 1:
                    del self._buf[:1]
                    out.append(sec_type)
                    self._stage = "client_init"
                    continue
                if sec_type == 2:
                    del self._buf[:1]
                    out.append(sec_type)
                    self._stage = "vnc_auth_response"
                    continue
                raise WsProtocolError(1002, f"Unsupported RFB security type: {sec_type}")

            if self._stage == "vnc_auth_response":
                if len(self._buf) < 16:
                    break
                out.extend(self._buf[:16])
                del self._buf[:16]
                self._stage = "client_init"
                continue

            if self._stage == "client_init":
                out.append(self._buf[0])
                del self._buf[:1]
                self._stage = "messages"
                continue

            # self._stage == "messages"
            msg_type = self._buf[0]
            if msg_type == 0:  # SetPixelFormat
                need = 20
                always_allow = True
            elif msg_type == 2:  # SetEncodings
                if len(self._buf) < 4:
                    break
                count = struct.unpack("!H", self._buf[2:4])[0]
                need = 4 + (4 * count)
                if need > self._max_buffer_bytes:
                    raise WsProtocolError(1009, "RFB SetEncodings exceeds limit")
                always_allow = True
            elif msg_type == 3:  # FramebufferUpdateRequest
                need = 10
                always_allow = True
            elif msg_type == 4:  # KeyEvent
                need = 8
                always_allow = False
            elif msg_type == 5:  # PointerEvent
                need = 6
                always_allow = False
            elif msg_type == 6:  # ClientCutText
                if len(self._buf) < 8:
                    break
                txt_len = struct.unpack("!I", self._buf[4:8])[0]
                need = 8 + txt_len
                if need > self._max_buffer_bytes:
                    raise WsProtocolError(1009, "RFB ClientCutText exceeds limit")
                always_allow = False
            else:
                raise WsProtocolError(1002, f"Unsupported RFB message type: {msg_type}")

            if len(self._buf) < need:
                break
            msg = bytes(self._buf[:need])
            del self._buf[:need]
            if always_allow or allow_input():
                out.extend(msg)

        return bytes(out)


_RfbClientGate = RfbClientGate


def ws_encode_frame(opcode: int, payload: bytes = b"") -> bytes:
    """Encode an unmasked server->client RFC 6455 WebSocket frame."""
    b0 = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        header = bytes((b0, n))
    elif n <= 0xFFFF:
        header = struct.pack("!BBH", b0, 126, n)
    else:
        header = struct.pack("!BBQ", b0, 127, n)
    return header + payload


_ws_encode_frame = ws_encode_frame


def ws_send_close(sock: socket.socket, code: int = 1000, reason: str = "") -> None:
    """Best-effort RFC 6455 close frame helper."""
    payload = struct.pack("!H", code) + reason.encode("utf-8", errors="ignore")[:123]
    try:
        sock.sendall(ws_encode_frame(0x8, payload))
    except OSError:
        pass


_ws_send_close = ws_send_close


def ws_try_decode_frame(buf: bytearray) -> tuple[bool, int, bytes] | None:
    """Decode one masked client->server RFC 6455 frame from `buf` in-place, or None if incomplete."""
    if len(buf) < 2:
        return None
    b0 = buf[0]
    b1 = buf[1]
    fin = bool(b0 & 0x80)
    rsv = b0 & 0x70
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F

    if rsv != 0:
        raise WsProtocolError(1002, "Non-zero RSV bits")
    if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
        raise WsProtocolError(1002, "Unsupported WebSocket opcode")
    if not masked:
        raise WsProtocolError(1002, "Client frames must be masked")
    if opcode >= 0x8 and (not fin or length > 125):
        raise WsProtocolError(1002, "Invalid control frame")

    pos = 2
    if length == 126:
        if len(buf) < 4:
            return None
        length = struct.unpack("!H", buf[2:4])[0]
        pos = 4
    elif length == 127:
        if len(buf) < 10:
            return None
        length = struct.unpack("!Q", buf[2:10])[0]
        if length >> 63:
            raise WsProtocolError(1002, "Invalid 64-bit payload length")
        pos = 10

    if length > MAX_WS_FRAME_BYTES:
        raise WsProtocolError(1009, "WebSocket frame too large")

    total = pos + 4 + length
    if len(buf) < total:
        return None

    mask = bytes(buf[pos : pos + 4])
    masked_data = bytes(buf[pos + 4 : total])
    del buf[:total]

    if not masked_data:
        return fin, opcode, b""

    mask_rep = (mask * ((len(masked_data) // 4) + 1))[: len(masked_data)]
    payload = (
        int.from_bytes(masked_data, "big") ^ int.from_bytes(mask_rep, "big")
    ).to_bytes(len(masked_data), "big")
    return fin, opcode, payload


_ws_try_decode_frame = ws_try_decode_frame


def validate_ws_upgrade_headers(handler) -> tuple[bool, str, int, str]:
    """Validate Origin/Referer/Sec-Fetch-Site and RFC 6455 handshake headers."""
    allowed = handler._allowed_host_netlocs()
    ok_org, origin = handler._get_single_header("Origin")
    if not ok_org or origin is None or not handler._valid_same_origin_url(origin, allowed):
        return False, "Forbidden: invalid or missing Origin", 403, ""

    ok_ref, referer = handler._get_single_header("Referer")
    if not ok_ref or (referer is not None and not handler._valid_same_origin_url(referer, allowed)):
        return False, "Forbidden: invalid Referer", 403, ""

    ok_sf, sec_fetch_site = handler._get_single_header("Sec-Fetch-Site")
    if not ok_sf or (
        sec_fetch_site is not None and sec_fetch_site.strip().lower() != "same-origin"
    ):
        return False, "Forbidden: cross-site WebSocket rejected", 403, ""

    ok_upg, upgrade = handler._get_single_header("Upgrade")
    if not ok_upg or not upgrade or upgrade.strip().lower() != "websocket":
        return False, "Bad WebSocket Upgrade header", 400, ""

    conn_hdr = handler.headers.get("Connection") or ""
    conn_tokens = {tok.strip().lower() for tok in conn_hdr.split(",") if tok.strip()}
    if "upgrade" not in conn_tokens:
        return False, "Bad Connection header for WebSocket", 400, ""

    ok_ver, ver = handler._get_single_header("Sec-WebSocket-Version")
    if not ok_ver or (ver or "").strip() != "13":
        return False, "Unsupported Sec-WebSocket-Version", 400, ""

    ok_key, raw_key = handler._get_single_header("Sec-WebSocket-Key")
    if not ok_key or not raw_key:
        return False, "Missing Sec-WebSocket-Key", 400, ""
    key = raw_key.strip()
    try:
        decoded_key = base64.b64decode(key.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        return False, "Invalid Sec-WebSocket-Key", 400, ""
    if len(decoded_key) != 16:
        return False, "Invalid Sec-WebSocket-Key length", 400, ""

    return True, "", 200, key


def connect_vnc_uds_with_wait(
    ctrl, session_gen: int, timeout_seconds: float = 2.0
) -> tuple[socket.socket | None, int, str]:
    """Wait up to timeout_seconds for the container VNC Unix socket to accept connections."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        if ctrl._shutdown_event.is_set() or not ctrl.is_ws_session_active(session_gen):
            return None, 409, "Сессия браузера завершена"
        sock_path = ctrl.get_vnc_target(session_gen)
        if not sock_path:
            return None, 409, "VNC-сокет браузера недоступен"
        uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            remaining = max(0.05, deadline - time.monotonic())
            uds.settimeout(min(0.5, remaining))
            uds.connect(sock_path)
            return uds, 200, ""
        except OSError:
            try:
                uds.close()
            except OSError:
                pass
            now = time.monotonic()
            if now >= deadline:
                return None, 503, "VNC-сервер браузера ещё не готов"
            time.sleep(min(0.05, deadline - now))


def handle_browser_ws(handler, params: dict[str, list[str]]) -> None:
    """Upgrade an authorized browser WebSocket request and bridge RFB traffic to container VNC UDS."""
    handler.close_connection = True
    ok_hdr, err_msg, err_status, ws_key = handler._validate_ws_upgrade_headers()
    if not ok_hdr:
        handler._send_json(err_status, {"error": err_msg})
        return

    tickets = params.get("ticket") or []
    if len(tickets) != 1 or not tickets[0]:
        handler._send_json(403, {"error": "Forbidden: missing WebSocket ticket"})
        return

    ok_ticket, session_gen = handler.controller.consume_ws_ticket(tickets[0])
    if not ok_ticket or session_gen is None:
        handler._send_json(403, {"error": "Forbidden: invalid or expired WebSocket ticket"})
        return

    uds, uds_status, uds_err = handler._connect_vnc_uds_with_wait(session_gen)
    if uds is None:
        handler._send_json(uds_status, {"error": uds_err})
        return

    registered = False
    try:
        if not handler.controller.register_ws_connection(
            session_gen, handler.connection, max_clients=MAX_BROWSER_WS_CLIENTS
        ):
            handler._send_json(
                503,
                {"error": "Превышен лимит активных подключений к браузеру"},
                extra_headers={"Retry-After": "2"},
            )
            return
        registered = True

        accept_token = base64.b64encode(
            hashlib.sha1((ws_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")

        handler.send_response(101)
        handler.send_header("Upgrade", "websocket")
        handler.send_header("Connection", "Upgrade")
        handler.send_header("Sec-WebSocket-Accept", accept_token)
        for k, v in SECURITY_HEADERS.items():
            handler.send_header(k, v)
        handler.end_headers()
        handler.wfile.flush()

        try:
            handler.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        # Drain any pipelined/coalesced client bytes from BufferedReader before raw select().
        client_buf = bytearray()
        handler.connection.settimeout(0.0)
        try:
            while len(client_buf) < MAX_WS_FRAME_BYTES + 14:
                chunk = handler.rfile.read1(65536)
                if not chunk:
                    break
                client_buf.extend(chunk)
        except BlockingIOError:
            pass
        handler.connection.settimeout(5.0)
        uds.settimeout(5.0)

        frag_opcode: int | None = None
        frag_buf = bytearray()
        rfb_gate = RfbClientGate()
        close_sent = False
        last_rx = time.monotonic()
        ping_sent_at: float | None = None

        def _forward_rfb_bytes(raw: bytes) -> None:
            gated = rfb_gate.feed(
                raw,
                allow_input=lambda: handler.controller.is_browser_takeover_active(
                    session_gen
                ),
            )
            if gated:
                uds.sendall(gated)

        def _pump_client_frames() -> bool:
            nonlocal frag_opcode, close_sent, ping_sent_at
            while True:
                try:
                    decoded = ws_try_decode_frame(client_buf)
                except WsProtocolError as exc:
                    ws_send_close(handler.connection, exc.code, exc.reason)
                    close_sent = True
                    return False
                if decoded is None:
                    return True
                fin, opcode, payload = decoded
                if opcode == 0x8:
                    close_code = 1000
                    if len(payload) >= 2:
                        candidate = struct.unpack("!H", payload[:2])[0]
                        if 1000 <= candidate <= 4999 and candidate not in (1004, 1005, 1006, 1015):
                            close_code = candidate
                    ws_send_close(handler.connection, close_code)
                    close_sent = True
                    return False
                if opcode == 0x9:
                    handler.connection.sendall(ws_encode_frame(0xA, payload))
                    continue
                if opcode == 0xA:
                    ping_sent_at = None
                    continue
                if opcode == 0x1:
                    ws_send_close(handler.connection, 1003, "Binary frames only")
                    close_sent = True
                    return False
                if opcode == 0x0:
                    if frag_opcode is None:
                        ws_send_close(handler.connection, 1002, "Unexpected continuation")
                        close_sent = True
                        return False
                    if len(frag_buf) + len(payload) > MAX_WS_FRAME_BYTES:
                        ws_send_close(handler.connection, 1009, "Message exceeds limit")
                        close_sent = True
                        return False
                    frag_buf.extend(payload)
                    if fin:
                        try:
                            _forward_rfb_bytes(bytes(frag_buf))
                        except WsProtocolError as exc:
                            ws_send_close(handler.connection, exc.code, exc.reason)
                            close_sent = True
                            return False
                        frag_buf.clear()
                        frag_opcode = None
                    continue
                # opcode == 0x2 (binary)
                if frag_opcode is not None:
                    ws_send_close(handler.connection, 1002, "Interleaved binary frame")
                    close_sent = True
                    return False
                if fin:
                    if payload:
                        try:
                            _forward_rfb_bytes(payload)
                        except WsProtocolError as exc:
                            ws_send_close(handler.connection, exc.code, exc.reason)
                            close_sent = True
                            return False
                else:
                    frag_opcode = 0x2
                    frag_buf.clear()
                    frag_buf.extend(payload)

        if client_buf and not _pump_client_frames():
            return

        while (
            not handler.controller._shutdown_event.is_set()
            and handler.controller.is_ws_session_active(session_gen)
        ):
            readable, _, _ = select.select([handler.connection, uds], [], [], 0.25)
            now = time.monotonic()

            if handler.connection in readable:
                chunk = handler.connection.recv(65536)
                if not chunk:
                    break
                last_rx = now
                ping_sent_at = None
                client_buf.extend(chunk)
                if not _pump_client_frames():
                    break

            if uds in readable:
                vnc_data = uds.recv(65536)
                if not vnc_data:
                    ws_send_close(handler.connection, 1001, "VNC stream ended")
                    close_sent = True
                    break
                handler.connection.sendall(ws_encode_frame(0x2, vnc_data))

            if not readable:
                if ping_sent_at is None and (now - last_rx) >= 20.0:
                    handler.connection.sendall(ws_encode_frame(0x9, b"qwen-vnc"))
                    ping_sent_at = now
                elif ping_sent_at is not None and (now - ping_sent_at) >= 10.0:
                    ws_send_close(handler.connection, 1001, "Keepalive timeout")
                    close_sent = True
                    break

        if not close_sent and (
            handler.controller._shutdown_event.is_set()
            or not handler.controller.is_ws_session_active(session_gen)
        ):
            ws_send_close(handler.connection, 1001, "Browser session closed")
    except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError, ValueError):
        pass
    finally:
        if registered:
            handler.controller.unregister_ws_connection(handler.connection)
        try:
            uds.close()
        except OSError:
            pass
