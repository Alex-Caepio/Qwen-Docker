"""Exercise the UI HTTP handler in memory, without binding a socket."""

from io import BytesIO
import json
from types import SimpleNamespace

from qwen_ui_server import QwenUIHandler


def post_json(ctrl, path, body):
    raw = json.dumps(body).encode()
    header = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{ctrl.port}\r\nX-Qwen-Token: {ctrl.token}\r\n"
              f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n\r\n")
    handler = QwenUIHandler.__new__(QwenUIHandler)
    handler.server = SimpleNamespace(controller=ctrl, server_port=ctrl.port)
    handler.client_address = ("127.0.0.1", 1)
    handler.rfile = BytesIO(header.encode() + raw)
    handler.wfile = BytesIO()
    handler.handle_one_request()
    headers, response = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
    return int(headers.split()[1]), json.loads(response)
