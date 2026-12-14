"""HTTP server, token/CSRF/Origin enforcement, CSP headers, static allowlist, and SSE."""

from __future__ import annotations

import base64
import binascii
import hashlib
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import queue
import secrets
import select
import socket
import struct
import sys
import time
import traceback
import urllib.parse

from .chat_attachments import MAX_UPLOAD_BODY, submit_attachments
from .chat_history import HistoryError
from .constants import (
    ALLOWED_MODULE_RE,
    ALLOWED_STYLE_RE,
    DEFAULT_PORT,
    MAX_BROWSER_WS_CLIENTS,
    MAX_REQUEST_BODY_BYTES,
    MAX_SSE_SUBSCRIBERS,
    MAX_WS_FRAME_BYTES,
    SECURITY_HEADERS,
    STATIC_ROUTES,
    now_iso,
    redact_secret,
)
from .controller import AppController, TooManySubscribersError


_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _WsProtocolError(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


def _ws_encode_frame(opcode: int, payload: bytes = b"") -> bytes:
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


def _ws_send_close(sock: socket.socket, code: int = 1000, reason: str = "") -> None:
    payload = struct.pack("!H", code) + reason.encode("utf-8", errors="ignore")[:123]
    try:
        sock.sendall(_ws_encode_frame(0x8, payload))
    except OSError:
        pass


def _ws_try_decode_frame(buf: bytearray) -> tuple[bool, int, bytes] | None:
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
        raise _WsProtocolError(1002, "Non-zero RSV bits")
    if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
        raise _WsProtocolError(1002, "Unsupported WebSocket opcode")
    if not masked:
        raise _WsProtocolError(1002, "Client frames must be masked")
    if opcode >= 0x8 and (not fin or length > 125):
        raise _WsProtocolError(1002, "Invalid control frame")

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
            raise _WsProtocolError(1002, "Invalid 64-bit payload length")
        pos = 10

    if length > MAX_WS_FRAME_BYTES:
        raise _WsProtocolError(1009, "WebSocket frame too large")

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


class QwenUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "QwenUIHTTPServer"

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(30.0)
        except OSError:
            pass

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    @property
    def controller(self) -> AppController:
        return self.server.controller

    def _get_single_header(self, name: str) -> tuple[bool, str | None]:
        vals = self.headers.get_all(name) or []
        if len(vals) > 1:
            return False, None
        if not vals:
            return True, None
        return True, vals[0]

    def _get_cookie_token(self) -> str:
        ok, raw = self._get_single_header("Cookie")
        if not ok or not raw:
            return ""
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(raw)
        except http.cookies.CookieError:
            return ""
        morsel = cookie.get("qwen_ui_token")
        return morsel.value if morsel else ""

    def _get_header_token(self) -> str:
        ok_tok, hdr = self._get_single_header("X-Qwen-Token")
        if not ok_tok:
            return ""
        if hdr:
            return hdr.strip()
        ok_auth, auth = self._get_single_header("Authorization")
        if not ok_auth or not auth:
            return ""
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _get_csrf_header(self) -> str:
        ok, hdr = self._get_single_header("X-Qwen-CSRF")
        return hdr.strip() if ok and hdr else ""

    def _token_ok(self, candidate: str) -> bool:
        if not candidate:
            return False
        return secrets.compare_digest(candidate, self.controller.token)

    def _cookie_token_ok(self, candidate: str) -> bool:
        if not candidate:
            return False
        return secrets.compare_digest(candidate, self.controller.cookie_token)

    def _csrf_token_ok(self, candidate: str) -> bool:
        if not candidate:
            return False
        return secrets.compare_digest(candidate, self.controller.csrf_token)

    def _is_api_get_authorized(self, query_token: str = "") -> bool:
        return (
            self._token_ok(self._get_header_token())
            or self._cookie_token_ok(self._get_cookie_token())
            or self._token_ok(query_token)
        )

    def _allowed_origin_netlocs(self) -> set[str]:
        port = self.controller.port
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            allowed.update({"127.0.0.1", "localhost"})
        return allowed

    def _allowed_host_netlocs(self) -> set[str]:
        allowed = set(self._allowed_origin_netlocs())
        try:
            sock_port = int(self.server.server_address[1])
        except (AttributeError, IndexError, TypeError, ValueError):
            sock_port = None
        if sock_port is not None:
            allowed.update({f"127.0.0.1:{sock_port}", f"localhost:{sock_port}"})
            if sock_port == 80:
                allowed.update({"127.0.0.1", "localhost"})
        return allowed

    def _is_valid_host(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        val = hosts[0].strip().lower()
        if not val:
            return False
        return val in self._allowed_host_netlocs()

    @staticmethod
    def _valid_same_origin_url(raw_val: str, allowed: set[str]) -> bool:
        val = raw_val.strip()
        if not val or val == "null":
            return False
        try:
            parsed = urllib.parse.urlsplit(val)
        except ValueError:
            return False
        if (
            parsed.scheme.lower() != "http"
            or parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            return False
        return parsed.netloc.lower() in allowed

    def _is_same_origin_post(self, *, require_origin: bool = False) -> bool:
        allowed = self._allowed_origin_netlocs()
        ok_org, origin = self._get_single_header("Origin")
        if not ok_org:
            return False
        if origin is None:
            if require_origin:
                return False
        elif not self._valid_same_origin_url(origin, allowed):
            return False

        ok_ref, referer = self._get_single_header("Referer")
        if not ok_ref:
            return False
        if referer is not None and not self._valid_same_origin_url(referer, allowed):
            return False

        ok_sf, _ = self._get_single_header("Sec-Fetch-Site")
        if not ok_sf:
            return False
        return True

    def _authorize_post(self) -> tuple[bool, str]:
        for hname in ("Origin", "Referer", "Sec-Fetch-Site", "X-Qwen-Token", "X-Qwen-CSRF"):
            ok, _ = self._get_single_header(hname)
            if not ok:
                return False, f"Forbidden: duplicate {hname} header"

        header_tok = self._get_header_token()
        cookie_tok = self._get_cookie_token()
        csrf_tok = self._get_csrf_header()

        if header_tok and self._token_ok(header_tok):
            if not self._is_same_origin_post(require_origin=bool(cookie_tok)):
                return False, "Cross-origin POST rejected"
            return True, ""

        if cookie_tok and self._cookie_token_ok(cookie_tok):
            if not csrf_tok or not self._csrf_token_ok(csrf_tok):
                return False, "Forbidden: missing X-Qwen-Token or X-Qwen-CSRF"
            if not self._is_same_origin_post(require_origin=True):
                return False, "Cross-origin POST rejected"
            _, sf_raw = self._get_single_header("Sec-Fetch-Site")
            sec_fetch = (sf_raw or "").strip().lower()
            if sec_fetch and sec_fetch not in ("same-origin", "none"):
                return False, "Cross-site cookie POST rejected"
            return True, ""

        return False, "Forbidden"

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
        close_conn: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if close_conn or status >= 400:
            self.close_connection = True
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body and getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            data,
            extra_headers=extra_headers,
        )

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        try:
            shortmsg, _ = self.responses[code]
        except KeyError:
            shortmsg = "Error"
        if message is None:
            message = shortmsg
        self.log_error("code %d, message %s", code, message)
        self.close_connection = True
        if code < 200 or code in (204, 205, 304):
            self._send_bytes(
                code,
                "application/json; charset=utf-8",
                b"",
                close_conn=True,
            )
            return
        self._send_json(code, {"error": str(message or shortmsg)})

    def _read_json_body(self, *, limit: int = MAX_REQUEST_BODY_BYTES) -> tuple[dict | None, str | None, int]:
        if self.headers.get("Transfer-Encoding"):
            return (
                None,
                "Transfer-Encoding не поддерживается; используйте Content-Length",
                411,
            )
        raw_lens = self.headers.get_all("Content-Length") or []
        if len(raw_lens) > 1:
            return None, "Дублирующийся заголовок Content-Length", 400
        if not raw_lens:
            return {}, None, 200
        raw_len = raw_lens[0].strip()
        if not raw_len:
            return {}, None, 200
        if not raw_len.isascii() or not raw_len.isdigit():
            return None, "Некорректный заголовок Content-Length", 400
        length = int(raw_len)
        if length > limit:
            return None, "Размер тела запроса превышает лимит", 413
        if length == 0:
            return {}, None, 200
        try:
            raw = self.rfile.read(length)
        except TimeoutError:
            return None, "Превышен тайм-аут чтения тела запроса", 408
        if len(raw) != length:
            return None, "Тело запроса передано не полностью", 400
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, "Некорректный JSON", 400
        if not isinstance(obj, dict):
            return None, "Ожидается JSON-объект", 400
        return obj, None, 200

    def _serve_web_file(
        self, filename: str, content_type: str, *, set_cookie: bool = False
    ) -> None:
        web_root = self.controller.web_dir.resolve()
        target = (web_root / filename).resolve()
        if web_root not in target.parents or not target.is_file():
            self._send_json(404, {"error": f"Файл {filename} не найден"})
            return
        data = target.read_bytes()
        headers = {}
        if set_cookie:
            headers["Set-Cookie"] = (
                f"qwen_ui_token={self.controller.cookie_token}; HttpOnly; SameSite=Strict; Path=/"
            )
        self._send_bytes(200, content_type, data, extra_headers=headers)

    def _handle_unexpected_error(self, method: str, exc: Exception) -> None:
        self.close_connection = True
        traceback.print_exc(file=sys.stderr)
        try:
            path_only = urllib.parse.urlsplit(self.path).path
            known_secrets = tuple(
                s
                for s in (
                    getattr(self.controller, "token", ""),
                    getattr(self.controller, "cookie_token", ""),
                    getattr(self.controller, "csrf_token", ""),
                )
                if s
            )
            detail = redact_secret(
                f"{type(exc).__name__}: {exc}",
                extra_secrets=known_secrets,
            )
            redact_fn = getattr(self.controller, "redact_text", None)
            if callable(redact_fn):
                detail = redact_fn(detail)
            self.controller.append_log(
                "error", f"HTTP 500 ({method} {path_only}): {detail}"
            )
        except Exception:
            pass
        try:
            self._send_json(500, {"error": "Внутренняя ошибка сервера"})
        except OSError:
            pass

    def do_GET(self) -> None:
        try:
            if not self._is_valid_host():
                self._send_json(403, {"error": "Forbidden: invalid Host"})
                return
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise
        except HistoryError as exc:
            self._send_json(500, {"error": str(exc)})
        except Exception as exc:
            self._handle_unexpected_error("GET", exc)

    def do_HEAD(self) -> None:
        try:
            if not self._is_valid_host():
                self._send_json(403, {"error": "Forbidden: invalid Host"})
                return
            req_path = urllib.parse.urlsplit(self.path).path
            if req_path == "/api/events":
                self._send_json(
                    405,
                    {"error": "Method not allowed"},
                    extra_headers={"Allow": "GET"},
                )
                return
            if req_path == "/api/browser/ws":
                self._send_json(
                    405,
                    {"error": "Method not allowed"},
                    extra_headers={"Allow": "GET"},
                )
                return
            if req_path == "/api/llm/models":
                self._send_json(
                    405,
                    {"error": "Method not allowed"},
                    extra_headers={"Allow": "GET, POST"},
                )
                return
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise
        except Exception as exc:
            self._handle_unexpected_error("HEAD", exc)

    def do_OPTIONS(self) -> None:
        try:
            if not self._is_valid_host():
                self._send_json(403, {"error": "Forbidden: invalid Host"})
                return
            self._send_bytes(
                204,
                "text/plain; charset=utf-8",
                b"",
                extra_headers={"Allow": "GET, HEAD, POST, OPTIONS"},
            )
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise
        except Exception as exc:
            self._handle_unexpected_error("OPTIONS", exc)

    def _handle_get(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        query_token = (params.get("token") or [""])[0]
        query_code = (params.get("code") or [""])[0]

        if path in ("/", "/index.html"):
            if query_code:
                is_head = getattr(self, "command", "GET") == "HEAD"
                code_ok = (
                    self.controller.has_bootstrap_code(query_code)
                    if is_head
                    else self.controller.consume_bootstrap_code(query_code)
                )
                if not code_ok:
                    self._send_bytes(
                        403,
                        "text/plain; charset=utf-8",
                        b"Forbidden: invalid or expired bootstrap code\n",
                    )
                    return
                self._serve_web_file(
                    "index.html",
                    "text/html; charset=utf-8",
                    set_cookie=not is_head,
                )
                return
            if query_token:
                if not self._token_ok(query_token):
                    self._send_bytes(
                        403,
                        "text/plain; charset=utf-8",
                        b"Forbidden: invalid session token\n",
                    )
                    return
                self._serve_web_file(
                    "index.html", "text/html; charset=utf-8", set_cookie=True
                )
                return
            if self._is_api_get_authorized():
                self._serve_web_file("index.html", "text/html; charset=utf-8")
                return
            self._send_bytes(
                403,
                "text/plain; charset=utf-8",
                b"Forbidden: open the URL with ?token=... printed in terminal\n",
            )
            return

        if path == "/favicon.ico":
            self._send_bytes(204, "image/x-icon", b"")
            return

        # Cookieless-safe static assets allowlist (JS/CSS/assessment HTML).
        if path in STATIC_ROUTES:
            fname, ctype = STATIC_ROUTES[path]
            self._serve_web_file(fname, ctype)
            return

        if path.startswith("/modules/"):
            mod_name = path[len("/modules/") :]
            if not ALLOWED_MODULE_RE.fullmatch(mod_name):
                self._send_json(404, {"error": "Not found"})
                return
            self._serve_web_file(
                f"modules/{mod_name}", "application/javascript; charset=utf-8"
            )
            return

        if path.startswith("/styles/"):
            style_name = path[len("/styles/") :]
            if not ALLOWED_STYLE_RE.fullmatch(style_name):
                self._send_json(404, {"error": "Not found"})
                return
            self._serve_web_file(
                f"styles/{style_name}", "text/css; charset=utf-8"
            )
            return

        if path == "/api/browser/ws":
            self._handle_browser_ws(params)
            return

        if path.startswith("/api/"):
            allow_query_token = path in ("/api/events", "/api/state")
            if not self._is_api_get_authorized(query_token if allow_query_token else ""):
                self._send_json(403, {"error": "Forbidden"})
                return
            ok_sf, raw_sf = self._get_single_header("Sec-Fetch-Site")
            if not ok_sf:
                self._send_json(403, {"error": "Forbidden: duplicate Sec-Fetch-Site"})
                return
            sec_fetch = (raw_sf or "").strip().lower()
            if (
                sec_fetch
                and not self._token_ok(self._get_header_token())
                and not self._token_ok(query_token if allow_query_token else "")
                and sec_fetch not in ("same-origin", "none")
            ):
                self._send_json(403, {"error": "Cross-site cookie GET rejected"})
                return
            if not self._is_same_origin_post(require_origin=False):
                self._send_json(403, {"error": "Cross-origin GET rejected"})
                return
            if path == "/api/state":
                raw_since = (params.get("since_seq") or [""])[0].strip()
                if raw_since and raw_since.isascii() and raw_since.isdigit():
                    self._send_json(
                        200, self.controller.get_state_since(int(raw_since))
                    )
                else:
                    self._send_json(200, self.controller.get_state())
                return
            if path == "/api/scope":
                self._send_json(200, self.controller.get_scope())
                return
            if path == "/api/chat/usage":
                self._send_json(200, self.controller.chat_settings.usage_report())
                return
            if path == "/api/sessions":
                raw_limit = (params.get("limit") or [""])[0].strip()
                raw_offset = (params.get("offset") or [""])[0].strip()
                limit_val: int | None = None
                offset_val = 0
                if raw_limit:
                    if not raw_limit.isascii() or not raw_limit.isdigit():
                        self._send_json(400, {"error": "Некорректный параметр limit"})
                        return
                    limit_val = int(raw_limit)
                    if limit_val <= 0:
                        self._send_json(400, {"error": "Параметр limit должен быть больше 0"})
                        return
                if raw_offset:
                    if not raw_offset.isascii() or not raw_offset.isdigit():
                        self._send_json(400, {"error": "Некорректный параметр offset"})
                        return
                    offset_val = int(raw_offset)
                if limit_val is None and offset_val == 0:
                    self._send_json(200, self.controller.list_sessions())
                else:
                    self._send_json(
                        200,
                        self.controller.list_sessions(limit=limit_val, offset=offset_val),
                    )
                return
            if path == "/api/assessment/catalog":
                self._send_json(200, self.controller.get_assessment_catalog())
                return
            if path == "/api/llm/models":
                req_provider = (params.get("provider") or [None])[0]
                req_base_url = (params.get("base_url") or [None])[0]
                status, payload = self.controller.fetch_llm_models(
                    provider=req_provider,
                    base_url=req_base_url,
                    allow_custom_url=False,
                )
                self._send_json(status, payload)
                return
            if path == "/api/events":
                self._handle_sse()
                return
            self._send_json(404, {"error": "Not found"})
            return

        self._send_json(404, {"error": "Not found"})

    def _is_sse_client_disconnected(self, *, probe_half_closed: bool) -> tuple[bool, bool]:
        """Probe client socket for disconnect/FIN without consuming incoming data."""
        conn = getattr(self, "connection", None)
        if conn is None:
            return False, probe_half_closed
        try:
            fd = conn.fileno()
            if fd < 0:
                return True, probe_half_closed
            if conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                return True, probe_half_closed
            readable, _, errored = select.select([conn], [], [conn], 0)
            if errored:
                return True, probe_half_closed
            if readable:
                peek = conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                if peek == b"":
                    if not probe_half_closed:
                        self.wfile.write(b":\n\n")
                        self.wfile.flush()
                        time.sleep(0.01)
                        if conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                            return True, True
                        return False, True
        except BlockingIOError:
            return False, probe_half_closed
        except (
            BrokenPipeError,
            ConnectionResetError,
            ConnectionAbortedError,
            OSError,
        ):
            return True, probe_half_closed
        except (ValueError, TypeError, AttributeError):
            return False, probe_half_closed
        return False, probe_half_closed

    def _handle_sse(self) -> None:
        self.close_connection = True
        try:
            self.connection.settimeout(15.0)
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        max_subs = getattr(self.server, "max_sse_subscribers", MAX_SSE_SUBSCRIBERS)
        try:
            q, snap = self.controller.subscribe_with_snapshot(
                max_subscribers=max_subs
            )
        except TooManySubscribersError as exc:
            self._send_json(
                503,
                {"error": str(exc)},
                extra_headers={"Retry-After": "5"},
            )
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()

            self.wfile.write(b": connected\n\nretry: 2000\n\n")
            self.wfile.flush()

            frame_id = 0

            def _write_sse(ev_name: str, data_json: str) -> None:
                nonlocal frame_id
                frame_id += 1
                self.wfile.write(
                    f"id: {frame_id}\nevent: {ev_name}\ndata: {data_json}\n\n".encode(
                        "utf-8"
                    )
                )

            snapshot_json = json.dumps(snap, ensure_ascii=False)
            _write_sse("snapshot", snapshot_json)
            self.wfile.flush()

            last_heartbeat = time.monotonic()
            half_closed_probed = False
            while not self.controller._shutdown_event.is_set():
                try:
                    item = q.get(timeout=2.0)
                except queue.Empty:
                    disconnected, half_closed_probed = self._is_sse_client_disconnected(
                        probe_half_closed=half_closed_probed
                    )
                    if disconnected:
                        break
                    now = time.monotonic()
                    if now - last_heartbeat >= 10.0:
                        hb = json.dumps(
                            {
                                "ts": now_iso(),
                                "state_seq": self.controller.get_state_seq(),
                            },
                            ensure_ascii=False,
                        )
                        _write_sse("heartbeat", hb)
                        self.wfile.flush()
                        last_heartbeat = now
                        half_closed_probed = False
                    continue
                if item is None:
                    break
                ev_name, payload_json = item
                if ev_name == "resync":
                    _write_sse("resync", payload_json)
                    snap_drain = getattr(self.controller, "snapshot_and_drain", None)
                    if callable(snap_drain):
                        fresh_state, saw_eof = snap_drain(q)
                    else:
                        fresh_state, saw_eof = self.controller.get_state(), False
                    fresh = json.dumps(fresh_state, ensure_ascii=False)
                    _write_sse("state", fresh)
                    self.wfile.flush()
                    last_heartbeat = time.monotonic()
                    if saw_eof:
                        break
                    continue
                _write_sse(ev_name, payload_json)
                self.wfile.flush()
                last_heartbeat = time.monotonic()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.controller.remove_subscriber(q)

    def _validate_ws_upgrade_headers(self) -> tuple[bool, str, int, str]:
        """Validate Origin/Sec-Fetch-Site and RFC 6455 handshake headers."""
        allowed = self._allowed_host_netlocs()
        ok_org, origin = self._get_single_header("Origin")
        if not ok_org or origin is None or not self._valid_same_origin_url(origin, allowed):
            return False, "Forbidden: invalid or missing Origin", 403, ""

        ok_ref, referer = self._get_single_header("Referer")
        if not ok_ref or (referer is not None and not self._valid_same_origin_url(referer, allowed)):
            return False, "Forbidden: invalid Referer", 403, ""

        ok_sf, sec_fetch_site = self._get_single_header("Sec-Fetch-Site")
        if not ok_sf or (
            sec_fetch_site is not None and sec_fetch_site.strip().lower() != "same-origin"
        ):
            return False, "Forbidden: cross-site WebSocket rejected", 403, ""

        ok_upg, upgrade = self._get_single_header("Upgrade")
        if not ok_upg or not upgrade or upgrade.strip().lower() != "websocket":
            return False, "Bad WebSocket Upgrade header", 400, ""

        conn_hdr = self.headers.get("Connection") or ""
        conn_tokens = {tok.strip().lower() for tok in conn_hdr.split(",") if tok.strip()}
        if "upgrade" not in conn_tokens:
            return False, "Bad Connection header for WebSocket", 400, ""

        ok_ver, ver = self._get_single_header("Sec-WebSocket-Version")
        if not ok_ver or (ver or "").strip() != "13":
            return False, "Unsupported Sec-WebSocket-Version", 400, ""

        ok_key, raw_key = self._get_single_header("Sec-WebSocket-Key")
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

    def _connect_vnc_uds_with_wait(self, session_gen: int, timeout_seconds: float = 2.0) -> tuple[socket.socket | None, int, str]:
        """Wait up to timeout_seconds for the container VNC Unix socket to accept connections."""
        deadline = time.monotonic() + timeout_seconds
        while True:
            if self.controller._shutdown_event.is_set() or not self.controller.is_ws_session_active(session_gen):
                return None, 409, "Сессия браузера завершена"
            sock_path = self.controller.get_vnc_target(session_gen)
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

    def _handle_browser_ws(self, params: dict[str, list[str]]) -> None:
        self.close_connection = True
        ok_hdr, err_msg, err_status, ws_key = self._validate_ws_upgrade_headers()
        if not ok_hdr:
            self._send_json(err_status, {"error": err_msg})
            return

        tickets = params.get("ticket") or []
        if len(tickets) != 1 or not tickets[0]:
            self._send_json(403, {"error": "Forbidden: missing WebSocket ticket"})
            return

        ok_ticket, session_gen = self.controller.consume_ws_ticket(tickets[0])
        if not ok_ticket or session_gen is None:
            self._send_json(403, {"error": "Forbidden: invalid or expired WebSocket ticket"})
            return

        uds, uds_status, uds_err = self._connect_vnc_uds_with_wait(session_gen)
        if uds is None:
            self._send_json(uds_status, {"error": uds_err})
            return

        registered = False
        try:
            if not self.controller.register_ws_connection(
                session_gen, self.connection, max_clients=MAX_BROWSER_WS_CLIENTS
            ):
                self._send_json(
                    503,
                    {"error": "Превышен лимит активных подключений к браузеру"},
                    extra_headers={"Retry-After": "2"},
                )
                return
            registered = True

            accept_token = base64.b64encode(
                hashlib.sha1((ws_key + _WS_MAGIC_GUID).encode("ascii")).digest()
            ).decode("ascii")

            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept_token)
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.flush()

            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

            # Drain any pipelined/coalesced client bytes from BufferedReader before raw select().
            client_buf = bytearray()
            self.connection.settimeout(0.0)
            try:
                while len(client_buf) < MAX_WS_FRAME_BYTES + 14:
                    chunk = self.rfile.read1(65536)
                    if not chunk:
                        break
                    client_buf.extend(chunk)
            except BlockingIOError:
                pass
            self.connection.settimeout(5.0)
            uds.settimeout(5.0)

            frag_opcode: int | None = None
            frag_buf = bytearray()
            close_sent = False
            last_rx = time.monotonic()
            ping_sent_at: float | None = None

            def _pump_client_frames() -> bool:
                nonlocal frag_opcode, close_sent, ping_sent_at
                while True:
                    try:
                        decoded = _ws_try_decode_frame(client_buf)
                    except _WsProtocolError as exc:
                        _ws_send_close(self.connection, exc.code, exc.reason)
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
                        _ws_send_close(self.connection, close_code)
                        close_sent = True
                        return False
                    if opcode == 0x9:
                        self.connection.sendall(_ws_encode_frame(0xA, payload))
                        continue
                    if opcode == 0xA:
                        ping_sent_at = None
                        continue
                    if opcode == 0x1:
                        _ws_send_close(self.connection, 1003, "Binary frames only")
                        close_sent = True
                        return False
                    if opcode == 0x0:
                        if frag_opcode is None:
                            _ws_send_close(self.connection, 1002, "Unexpected continuation")
                            close_sent = True
                            return False
                        if len(frag_buf) + len(payload) > MAX_WS_FRAME_BYTES:
                            _ws_send_close(self.connection, 1009, "Message exceeds limit")
                            close_sent = True
                            return False
                        frag_buf.extend(payload)
                        if fin:
                            uds.sendall(bytes(frag_buf))
                            frag_buf.clear()
                            frag_opcode = None
                        continue
                    # opcode == 0x2 (binary)
                    if frag_opcode is not None:
                        _ws_send_close(self.connection, 1002, "Interleaved binary frame")
                        close_sent = True
                        return False
                    if fin:
                        if payload:
                            uds.sendall(payload)
                    else:
                        frag_opcode = 0x2
                        frag_buf.clear()
                        frag_buf.extend(payload)

            if client_buf and not _pump_client_frames():
                return

            while (
                not self.controller._shutdown_event.is_set()
                and self.controller.is_ws_session_active(session_gen)
            ):
                readable, _, _ = select.select([self.connection, uds], [], [], 0.25)
                now = time.monotonic()

                if self.connection in readable:
                    chunk = self.connection.recv(65536)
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
                        _ws_send_close(self.connection, 1001, "VNC stream ended")
                        close_sent = True
                        break
                    self.connection.sendall(_ws_encode_frame(0x2, vnc_data))

                if not readable:
                    if ping_sent_at is None and (now - last_rx) >= 20.0:
                        self.connection.sendall(_ws_encode_frame(0x9, b"qwen-vnc"))
                        ping_sent_at = now
                    elif ping_sent_at is not None and (now - ping_sent_at) >= 10.0:
                        _ws_send_close(self.connection, 1001, "Keepalive timeout")
                        close_sent = True
                        break

            if not close_sent and (
                self.controller._shutdown_event.is_set()
                or not self.controller.is_ws_session_active(session_gen)
            ):
                _ws_send_close(self.connection, 1001, "Browser session closed")
        except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError, ValueError):
            pass
        finally:
            if registered:
                self.controller.unregister_ws_connection(self.connection)
            try:
                uds.close()
            except OSError:
                pass

    def do_POST(self) -> None:
        try:
            if not self._is_valid_host():
                self._send_json(403, {"error": "Forbidden: invalid Host"})
                return
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            raise
        except HistoryError as exc:
            self._send_json(500, {"error": str(exc)})
        except Exception as exc:
            self._handle_unexpected_error("POST", exc)

    def _handle_post(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith("/api/"):
            self._send_json(404, {"error": "Not found"})
            return
        if path == "/api/assessment/tool-run":
            # The client container gets a short-lived capability for this endpoint only.
            ok_tok, raw_tok = self._get_single_header("X-Qwen-Assessment-Token")
            ok_org, origin = self._get_single_header("Origin")
            ok_ref, referer = self._get_single_header("Referer")
            token = (raw_tok or "").strip()
            if (
                not ok_tok
                or not ok_org
                or not ok_ref
                or origin
                or referer
                or not self.controller.authorize_assessment_tool(token)
            ):
                self._send_json(403, {"error": "Forbidden"})
                return
            body, err, body_status = self._read_json_body()
            if err is not None or body is None:
                self._send_json(body_status, {"error": err or "Bad request"})
                return
            status, payload = self.controller.run_http_assessment(body, source="chat")
            self._send_json(status, payload)
            return
        ok_auth, auth_err = self._authorize_post()
        if not ok_auth:
            self._send_json(403, {"error": auth_err})
            return

        limit = MAX_UPLOAD_BODY if path == "/api/chat/attachments" else MAX_REQUEST_BODY_BYTES
        body, err, body_status = self._read_json_body(limit=limit)
        if err is not None or body is None:
            self._send_json(body_status, {"error": err or "Bad request"})
            return

        if path == "/api/chat/attachments":
            self._send_json(*submit_attachments(self.controller, body))
            return

        if path == "/api/session/start":
            raw_preserve = body.get("preserve_messages")
            if raw_preserve is not None and not isinstance(raw_preserve, bool):
                self._send_json(
                    400, {"error": "Поле preserve_messages должно быть булевым"}
                )
                return
            preserve = raw_preserve is True
            ctrl = self.controller
            custom_start = (
                "start_session" in ctrl.__dict__
                or type(ctrl).start_session is not AppController.start_session
            )
            if custom_start:
                if preserve:
                    ok, msg = ctrl.start_session(
                        body,
                        confirm_base_url=body.get("confirm_base_url") is True,
                        preserve_messages=True,
                    )
                else:
                    ok, msg = ctrl.start_session(
                        body,
                        confirm_base_url=body.get("confirm_base_url") is True,
                    )
                status_code = 200 if ok else 400
            else:
                status_code, msg = ctrl.start_session_with_status(
                    body,
                    confirm_base_url=body.get("confirm_base_url") is True,
                    preserve_messages=preserve,
                )
            if status_code != 200:
                self._send_json(status_code, {"error": msg})
                return
            self._send_json(200, {"ok": True, "state": ctrl.get_state()})
            return

        if path == "/api/session/stop":
            state = self.controller.stop_session()
            self._send_json(200, {"ok": True, "state": state})
            return

        if path == "/api/session/bypass":
            status, payload = self.controller.set_bypass_permissions(
                body.get("enabled")
            )
            self._send_json(status, payload)
            return

        if path == "/api/llm/key":
            status, payload = self.controller.set_api_key(
                body.get("api_key"),
                provider=body.get("provider"),
                remember=body.get("remember", False),
                base_url=body.get("base_url"),
            )
            self._send_json(status, payload)
            return

        if path == "/api/llm/models":
            status, payload = self.controller.fetch_llm_models(
                provider=body.get("provider"),
                base_url=body.get("base_url"),
                allow_custom_url=True,
                confirm_base_url=body.get("confirm_base_url") is True,
            )
            self._send_json(status, payload)
            return

        if path == "/api/chat/prompt":
            status, payload = self.controller.send_prompt(body.get("text", ""))
            self._send_json(status, payload)
            return

        if path == "/api/chat/approve":
            status, payload = self.controller.send_approval(
                body.get("id", ""), body.get("allow")
            )
            self._send_json(status, payload)
            return

        if path == "/api/chat/new":
            status, payload = self.controller.new_chat()
            self._send_json(status, payload)
            return

        if path == "/api/chat/cancel":
            status, payload = self.controller.cancel_turn()
            self._send_json(status, payload)
            return

        if path == "/api/chat/export":
            self._send_json(200, self.controller.export_chat())
            return

        if path == "/api/sessions/retention":
            self._send_json(*self.controller.chat_settings.set_retention(body.get("days")))
            return

        if path == "/api/sessions/clear":
            self._send_json(*self.controller.chat_settings.clear_chat_history(body.get("confirm")))
            return

        if path == "/api/chat/rates":
            self._send_json(*self.controller.chat_settings.set_rates(body))
            return

        if path == "/api/sessions/branch":
            self._send_json(*self.controller.chat_settings.branch_text(body))
            return

        if path == "/api/sessions/search":
            self._send_json(
                *self.controller.chat_settings.search_sessions(
                    body.get("query"),
                    include_snippets=bool(body.get("include_snippets")),
                )
            )
            return

        if path == "/api/sessions/organize":
            self._send_json(*self.controller.chat_settings.organize_session(body))
            return

        if path == "/api/sessions/save":
            status, payload = self.controller.save_current_session(
                title=body.get("title")
            )
            self._send_json(status, payload)
            return

        if path == "/api/sessions/load":
            status, payload = self.controller.load_session(body.get("id"))
            self._send_json(status, payload)
            return

        if path == "/api/sessions/rename":
            status, payload = self.controller.rename_session(
                body.get("id"), body.get("title")
            )
            self._send_json(status, payload)
            return

        if path == "/api/sessions/delete":
            status, payload = self.controller.delete_session(body.get("id"))
            self._send_json(status, payload)
            return

        if path == "/api/sessions/export":
            req_id = body.get("id")
            if req_id == "":
                req_id = None
            status, payload = self.controller.export_session(req_id)
            self._send_json(status, payload)
            return

        if path == "/api/scope":
            content = body.get("content")
            if not isinstance(content, str):
                self._send_json(400, {"error": "Поле content должно быть строкой"})
                return
            try:
                scope = self.controller.set_scope(content)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, scope)
            return

        if path == "/api/assessment/run":
            status, payload = self.controller.run_http_assessment(body)
            self._send_json(status, payload)
            return

        if path == "/api/assessment/openapi-parse":
            status, payload = self.controller.parse_openapi(body)
            self._send_json(status, payload)
            return

        if path == "/api/assessment/cancel":
            payload = self.controller.cancel_http_assessment()
            self._send_json(200, payload)
            return

        if path == "/api/browser/ws-ticket":
            status, payload = self.controller.issue_ws_ticket()
            self._send_json(status, payload)
            return

        if path == "/api/browser/takeover":
            enabled = body.get("enabled")
            if not isinstance(enabled, bool):
                self._send_json(400, {"error": "Поле enabled должно быть булевым"})
                return
            status, payload = self.controller.set_browser_takeover(enabled)
            self._send_json(status, payload)
            return

        if path == "/api/health/refresh":
            health = self.controller.refresh_health()
            self._send_json(200, {"ok": True, "health": health})
            return

        if path == "/api/build":
            raw_no_cache = body.get("no_cache", False)
            if not isinstance(raw_no_cache, bool):
                self._send_json(400, {"error": "Поле no_cache должно быть булевым"})
                return
            status, payload = self.controller.start_build(no_cache=raw_no_cache)
            self._send_json(status, payload)
            return

        self._send_json(404, {"error": "Not found"})


class QwenUIHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64
    max_sse_subscribers = MAX_SSE_SUBSCRIBERS

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        controller: AppController,
    ) -> None:
        self.controller = controller
        super().__init__(server_address, RequestHandlerClass)
        self.controller.port = self.server_address[1]

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def create_http_server(
    controller: AppController, port: int | None = None
) -> QwenUIHTTPServer:
    """Bind strictly to 127.0.0.1. Auto-picks free port if default 8765 is busy."""
    if port is not None:
        return QwenUIHTTPServer(("127.0.0.1", port), QwenUIHandler, controller)
    try:
        return QwenUIHTTPServer(("127.0.0.1", DEFAULT_PORT), QwenUIHandler, controller)
    except OSError:
        return QwenUIHTTPServer(("127.0.0.1", 0), QwenUIHandler, controller)
