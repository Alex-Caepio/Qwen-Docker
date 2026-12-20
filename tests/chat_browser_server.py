"""Real loopback HTTP/SSE for chat_browser.mjs with a simulated session and replies."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import threading

from qwen_ui_server import AppController, create_http_server
from tests.conftest import REPO_ROOT, seed_running_session


@contextmanager
def serve(directory, port):
    ctrl = AppController(base_dir=directory, state_file=directory / "chat.sqlite3")
    ctrl.web_dir = REPO_ROOT / "web"
    ctrl.fetch_llm_models = lambda *a, **kw: (200, {"ok": True, "models": ["demo"]})
    ctrl._send_rpc_cmd = lambda payload, **kw: (payload["cmd"] == "prompt", None)
    gen = seed_running_session(ctrl)
    server = create_http_server(ctrl, port)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield ctrl, gen
    finally:
        server.begin_drain()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        ctrl.shutdown()


def main():
    for key in ("OPENAI_API_KEY", "LLM_BASE_URL", "LLM_PROVIDER"):
        os.environ.pop(key, None)
    os.environ["AIMLAPI_API_KEY"] = "test-placeholder"
    os.environ["LLM_MODEL"] = "demo"
    port = 0
    with tempfile.TemporaryDirectory() as workdir:
        for iteration in range(2):
            with serve(Path(workdir), port) as (ctrl, gen):
                port = ctrl.port
                if iteration:
                    restored = {msg["id"]: msg for msg in ctrl.get_state()["messages"]}
                    start = {"token": ctrl.token, "restored": restored}
                else:
                    start = {"code": ctrl.issue_bootstrap_code()}
                print(json.dumps({"port": port, **start}), flush=True)
                while True:
                    try:
                        command = input()
                    except EOFError:
                        return
                    if command == "restart":
                        break
                    event = json.loads(command)
                    assert event["event"] in {"status", "assistant_start", "assistant_delta", "assistant", "history_cleared"}
                    ctrl._handle_rpc_event(gen, event)
                    print(ctrl.get_state()["state_seq"], flush=True)


if __name__ == "__main__":
    main()
