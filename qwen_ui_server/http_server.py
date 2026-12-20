"""HTTP server, token/CSRF/Origin enforcement, CSP headers, static allowlist, and SSE."""

from __future__ import annotations

import concurrent.futures
from contextlib import contextmanager
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import queue
import secrets
import select
import socket
import sys
import threading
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
    SECURITY_HEADERS,
    STATIC_ROUTES,
    now_iso,
    redact_secret,
)
from .controller import AppController, TooManySubscribersError
from .ws_vnc_proxy import (
    _WS_MAGIC_GUID,
    _RfbClientGate,
    _WsProtocolError,
    _ws_encode_frame,
    _ws_send_close,
    _ws_try_decode_frame,
    connect_vnc_uds_with_wait,
    handle_browser_ws,
    validate_ws_upgrade_headers,
)


DEFAULT_HTTP_MAX_WORKERS = 24


class QwenUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "QwenUIHTTPServer"

    def setup(self) -> None:
        self._stream_handed_off = False
        super().setup()
        try:
            self.connection.settimeout(30.0)
        except OSError:
            pass

    def handle_one_request(self) -> None:
        if getattr(getattr(self, "server", None), "is_draining", False):
            self.close_connection = True
            return
        super().handle_one_request()

    @contextmanager
    def _server_in_flight(self):
        srv = getattr(self, "server", None)
        tracker = getattr(srv, "track_in_flight", None) if srv is not None else None
        if callable(tracker):
            with tracker():
                yield
        else:
            yield

    def finish(self) -> None:
        if getattr(self, "_stream_handed_off", False):
            return
        super().finish()

    def _finalize_handed_off_stream(self) -> None:
        self._stream_handed_off = False
        try:
            super().finish()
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
        if close_conn or status >= 400 or getattr(getattr(self, "server", None), "is_draining", False):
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

    def _read_json_body(
        self,
        *,
        limit: int = MAX_REQUEST_BODY_BYTES,
        timeout_seconds: float = 30.0,
    ) -> tuple[dict | None, str | None, int]:
        """Read and parse a Content-Length JSON object with an overall slowloris wall-clock deadline."""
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
        deadline = time.monotonic() + max(0.05, float(timeout_seconds))
        conn = getattr(self, "connection", None)
        has_settimeout = conn is not None and callable(getattr(conn, "settimeout", None))
        read_fn = getattr(self.rfile, "read1", None) or self.rfile.read
        chunks = bytearray()
        try:
            while len(chunks) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, "Превышен тайм-аут чтения тела запроса", 408
                if has_settimeout:
                    try:
                        conn.settimeout(min(30.0, max(0.05, remaining)))
                    except (OSError, AttributeError):
                        pass
                chunk = read_fn(min(65536, length - len(chunks)))
                if not chunk:
                    break
                chunks.extend(chunk)
        except TimeoutError:
            return None, "Превышен тайм-аут чтения тела запроса", 408
        finally:
            if has_settimeout:
                try:
                    conn.settimeout(30.0)
                except (OSError, AttributeError):
                    pass
        if len(chunks) != length:
            return None, "Тело запроса передано не полностью", 400
        try:
            obj = json.loads(bytes(chunks).decode("utf-8"))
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
            with self._server_in_flight():
                if not self._is_valid_host():
                    self._send_json(403, {"error": "Forbidden: invalid Host"})
                    return
                if getattr(getattr(self, "server", None), "is_draining", False):
                    self._send_json(503, {"error": "Сервер завершает работу"})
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
            with self._server_in_flight():
                if not self._is_valid_host():
                    self._send_json(403, {"error": "Forbidden: invalid Host"})
                    return
                if getattr(getattr(self, "server", None), "is_draining", False):
                    self._send_json(503, {"error": "Сервер завершает работу"})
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
        except HistoryError as exc:
            self._send_json(500, {"error": str(exc)})
        except Exception as exc:
            self._handle_unexpected_error("HEAD", exc)

    def do_OPTIONS(self) -> None:
        try:
            with self._server_in_flight():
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
            if path == "/api/chat/db-backup":
                header_tok = self._get_header_token()
                cookie_tok = self._get_cookie_token()
                csrf_tok = self._get_csrf_header()
                if not self._token_ok(header_tok) and not (
                    self._cookie_token_ok(cookie_tok) and self._csrf_token_ok(csrf_tok)
                ):
                    self._send_json(403, {"error": "Forbidden: missing X-Qwen-Token or X-Qwen-CSRF"})
                    return
                status, backup_bytes, err_msg = self.controller.export_sqlite_backup()
                if status != 200 or backup_bytes is None:
                    self._send_json(status, {"error": err_msg or "Ошибка создания резервной копии"})
                    return
                self._send_bytes(
                    200,
                    "application/x-sqlite3",
                    backup_bytes,
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="qwen-history-backup.sqlite3"',
                    },
                )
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
                    self.wfile.write(b":\n\n")
                    self.wfile.flush()
                    if not probe_half_closed:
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
        srv = getattr(self, "server", None)
        submit_fn = getattr(srv, "submit_stream_worker", None) if srv is not None else None
        if callable(submit_fn):
            if not submit_fn(self, lambda: self._run_sse_stream(q, snap)):
                self.controller.remove_subscriber(q)
                self._send_json(
                    503,
                    {"error": "Сервер завершает работу или потоковый пул заполнен."},
                    extra_headers={"Retry-After": "5"},
                )
            return
        self._run_sse_stream(q, snap)

    def _run_sse_stream(self, q: queue.Queue, snap: dict) -> None:
        srv = getattr(self, "server", None)
        reg_fn = getattr(srv, "register_sse_queue", None) if srv is not None else None
        unreg_fn = getattr(srv, "unregister_sse_queue", None) if srv is not None else None
        if callable(reg_fn):
            reg_fn(q)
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
            while not self.controller.is_shutting_down() and not getattr(srv, "is_draining", False):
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
            if callable(unreg_fn):
                unreg_fn(q)
            self.controller.remove_subscriber(q)

    def _validate_ws_upgrade_headers(self) -> tuple[bool, str, int, str]:
        return validate_ws_upgrade_headers(self)

    def _connect_vnc_uds_with_wait(self, session_gen: int, timeout_seconds: float = 2.0) -> tuple[socket.socket | None, int, str]:
        return connect_vnc_uds_with_wait(self.controller, session_gen, timeout_seconds=timeout_seconds)

    def _handle_browser_ws(self, params: dict[str, list[str]]) -> None:
        self.close_connection = True
        srv = getattr(self, "server", None)
        submit_fn = getattr(srv, "submit_stream_worker", None) if srv is not None else None
        if callable(submit_fn):
            if not submit_fn(self, lambda: handle_browser_ws(self, params)):
                self._send_json(
                    503,
                    {"error": "Сервер завершает работу или потоковый пул заполнен."},
                    extra_headers={"Retry-After": "5"},
                )
            return
        handle_browser_ws(self, params)

    def _run_with_heavy_slot(self, slot_name: str, fn) -> None:
        semaphores = getattr(getattr(self, "server", None), "_heavy_semaphores", None)
        sem = semaphores.get(slot_name) if isinstance(semaphores, dict) else None
        if sem is not None and not sem.acquire(blocking=False):
            self._send_json(
                503,
                {"error": "Сервер занят обработкой аналогичного запроса. Повторите позже."},
                extra_headers={"Retry-After": "2"},
            )
            return
        try:
            status, payload = fn()
            self._send_json(status, payload)
        finally:
            if sem is not None:
                sem.release()

    def do_POST(self) -> None:
        try:
            with self._server_in_flight():
                if not self._is_valid_host():
                    self._send_json(403, {"error": "Forbidden: invalid Host"})
                    return
                if getattr(getattr(self, "server", None), "is_draining", False):
                    self._send_json(503, {"error": "Сервер завершает работу"})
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
            self._run_with_heavy_slot(
                "attachments", lambda: submit_attachments(self.controller, body)
            )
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
            # Only legacy callers that omit the field can target the current chat implicitly.
            session_id = (body["session_id"] or "") if "session_id" in body else None
            status, payload = self.controller.send_prompt(body.get("text", ""), session_id=session_id)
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
            self._run_with_heavy_slot(
                "assessment", lambda: self.controller.run_http_assessment(body)
            )
            return

        if path == "/api/assessment/replay":
            self._run_with_heavy_slot(
                "replay", lambda: self.controller.run_http_replay(body)
            )
            return

        if path == "/api/assessment/ingest-scan":
            status, payload = self.controller.ingest_scan(body)
            self._send_json(status, payload)
            return

        if path == "/api/assessment/openapi-parse":
            self._run_with_heavy_slot(
                "openapi", lambda: self.controller.parse_openapi(body)
            )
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
        *,
        max_workers: int = DEFAULT_HTTP_MAX_WORKERS,
    ) -> None:
        self.controller = controller
        self._http_max_workers = max(1, int(max_workers))
        self._http_max_pending = max(self._http_max_workers * 3, self._http_max_workers + 8)
        self._http_admission = threading.BoundedSemaphore(self._http_max_pending)
        self._http_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._http_max_workers,
            thread_name_prefix="qwen-http",
        )
        self._stream_max_workers = (
            max(int(self.max_sse_subscribers), MAX_SSE_SUBSCRIBERS)
            + MAX_BROWSER_WS_CLIENTS
            + 8
        )
        self._stream_slots = threading.BoundedSemaphore(self._stream_max_workers)
        self._stream_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._stream_max_workers,
            thread_name_prefix="qwen-stream",
        )
        self._conn_lock = threading.Lock()
        self._drain_cond = threading.Condition(self._conn_lock)
        self._draining = False
        self._closed = False
        self._in_flight_requests = 0
        self._active_streams = 0
        self._active_sockets: set[socket.socket] = set()
        self._handed_off_requests: set[socket.socket] = set()
        self._sse_queues: set[queue.Queue] = set()
        self._heavy_semaphores = {
            "attachments": threading.BoundedSemaphore(2),
            "openapi": threading.BoundedSemaphore(2),
            "assessment": threading.BoundedSemaphore(4),
            "replay": threading.BoundedSemaphore(4),
        }
        super().__init__(server_address, RequestHandlerClass)
        self.controller.port = self.server_address[1]

    @property
    def is_draining(self) -> bool:
        with self._conn_lock:
            return self._draining or self._closed

    @contextmanager
    def track_in_flight(self):
        with self._conn_lock:
            self._in_flight_requests += 1
        try:
            yield
        finally:
            with self._conn_lock:
                self._in_flight_requests = max(0, self._in_flight_requests - 1)
                if self._in_flight_requests == 0 and self._active_streams == 0:
                    self._drain_cond.notify_all()

    def register_sse_queue(self, q: queue.Queue) -> None:
        with self._conn_lock:
            self._sse_queues.add(q)

    def unregister_sse_queue(self, q: queue.Queue) -> None:
        with self._conn_lock:
            self._sse_queues.discard(q)

    def _reject_unavailable_socket(self, request: socket.socket, message: str) -> None:
        payload = json.dumps({"error": message}, ensure_ascii=False).encode("utf-8")
        try:
            request.settimeout(0.5)
            head = (
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json; charset=utf-8\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Retry-After: 2\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            request.sendall(head + payload)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def _consume_handed_off(self, request: socket.socket) -> bool:
        with self._conn_lock:
            if request in self._handed_off_requests:
                self._handed_off_requests.discard(request)
                return True
            return False

    def submit_stream_worker(self, handler: QwenUIHandler, stream_fn) -> bool:
        """Promote an authenticated SSE/WS handler out of the REST pool into the bounded stream pool."""
        if not self._stream_slots.acquire(blocking=False):
            return False
        req_sock = handler.request
        with self._conn_lock:
            if self._draining or self._closed:
                self._stream_slots.release()
                return False
            self._handed_off_requests.add(req_sock)
            self._active_streams += 1
        handler._stream_handed_off = True
        handler.close_connection = True

        def _run_stream() -> None:
            try:
                stream_fn()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass
            except Exception:
                self.handle_error(req_sock, handler.client_address)
            finally:
                try:
                    handler._finalize_handed_off_stream()
                finally:
                    with self._conn_lock:
                        self._active_sockets.discard(req_sock)
                        self._active_streams = max(0, self._active_streams - 1)
                        if self._in_flight_requests == 0 and self._active_streams == 0:
                            self._drain_cond.notify_all()
                    self._stream_slots.release()
                    self.shutdown_request(req_sock)

        try:
            self._stream_pool.submit(_run_stream)
            return True
        except RuntimeError:
            with self._conn_lock:
                self._handed_off_requests.discard(req_sock)
                self._active_streams = max(0, self._active_streams - 1)
                if self._in_flight_requests == 0 and self._active_streams == 0:
                    self._drain_cond.notify_all()
            handler._stream_handed_off = False
            self._stream_slots.release()
            return False

    def _process_request_pooled(self, request: socket.socket, client_address) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self._http_admission.release()
            if not self._consume_handed_off(request):
                with self._conn_lock:
                    self._active_sockets.discard(request)
                self.shutdown_request(request)

    def process_request(self, request, client_address) -> None:
        """Dispatch connection into bounded HTTP pool without spawning unbounded threads."""
        with self._conn_lock:
            draining = self._draining or self._closed
        if draining:
            self._reject_unavailable_socket(request, "Сервер завершает работу")
            return
        if not self._http_admission.acquire(blocking=False):
            self._reject_unavailable_socket(request, "Сервер перегружен запросами")
            return
        with self._conn_lock:
            if self._draining or self._closed:
                self._http_admission.release()
                self._reject_unavailable_socket(request, "Сервер завершает работу")
                return
            self._active_sockets.add(request)
        try:
            self._http_pool.submit(self._process_request_pooled, request, client_address)
        except RuntimeError:
            with self._conn_lock:
                self._active_sockets.discard(request)
            self._http_admission.release()
            self.shutdown_request(request)

    def begin_drain(self) -> None:
        """Stop accepting new work, set Connection: close on responses, and wake active SSE streams."""
        with self._conn_lock:
            self._draining = True
            queues = list(self._sse_queues)
        for q in queues:
            try:
                q.put_nowait(None)
            except queue.Full:
                pass

    def drain_connections(self, timeout: float = 2.0) -> bool:
        """Wait up to `timeout` seconds for active requests and streams to finish cleanly."""
        self.begin_drain()
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._drain_cond:
            while self._in_flight_requests > 0 or self._active_streams > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._drain_cond.wait(timeout=remaining)
        return True

    def server_close(self) -> None:
        self.drain_connections(timeout=1.5)
        with self._conn_lock:
            self._closed = True
            leftover = list(self._active_sockets)
            self._active_sockets.clear()
            self._handed_off_requests.clear()
        for sock in leftover:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        for pool in (self._http_pool, self._stream_pool):
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
        super().server_close()

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def create_http_server(
    controller: AppController,
    port: int | None = None,
    *,
    max_workers: int = DEFAULT_HTTP_MAX_WORKERS,
) -> QwenUIHTTPServer:
    """Bind strictly to 127.0.0.1. Auto-picks free port if default 8765 is busy."""
    if port is not None:
        return QwenUIHTTPServer(
            ("127.0.0.1", port), QwenUIHandler, controller, max_workers=max_workers
        )
    try:
        return QwenUIHTTPServer(
            ("127.0.0.1", DEFAULT_PORT), QwenUIHandler, controller, max_workers=max_workers
        )
    except OSError:
        return QwenUIHTTPServer(
            ("127.0.0.1", 0), QwenUIHandler, controller, max_workers=max_workers
        )
