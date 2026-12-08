# Embedded VNC Browser (Variant 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a live, interactive, user-takeover-capable embedded Chromium viewer inside Qwen-Docker's Web UI (`/`) using in-container `Xvnc` + `matchbox-window-manager`, host-isolated UDS + RFC 6455 WebSocket proxy, in-container SSRF/Scope proxy, and a zero-dependency ES-module RFB 3.8 `<canvas>` client.

**Architecture:** The `client` container runs `Xvnc` (`:99`, UDS `/vnc/vnc.sock`, `0666`, `-nolisten tcp`, `-SecurityTypes None`) and `matchbox-window-manager -use_titlebar yes` inside a host-isolated bind mount (`0700` outer dir / `setfacl u:10001:rwx` or `0777` inner `vnc/`). `@playwright/mcp` launches headed Chromium with `--user-data-dir` and `--proxy-server` pointing at an in-container asyncio SSRF/Scope proxy (`BrowserFilterProxy`), while `qwen_ui_server` mints 30s single-use WS tickets and upgrades `GET /api/browser/ws` into an RFC 6455 binary tunnel to `/vnc/vnc.sock` consumed by `web/modules/vnc_client.js` and `#browser-pane`.

**Tech Stack:** Docker (`kalilinux/kali-rolling`, `tigervnc-standalone-server`, `matchbox-window-manager`, Chromium `--sandbox`, `@playwright/mcp 0.0.86`), Python 3.10+ stdlib (`asyncio`, `socket`, `select`, `http.server`, `hashlib`, `base64`), Vanilla HTML/CSS/ES2022 (`CanvasRenderingContext2D`, `DecompressionStream("deflate")`, `WebSocket`), `pytest`, `node --check`, `node --test`.

**Spec:** [2026-12-08-embedded-vnc-browser-design.md](file:///home/aliaksei/Downloads/Qwen-Docker/docs/superpowers/specs/2026-12-08-embedded-vnc-browser-design.md)

## Global Constraints

- **Stream isolation (ZERO file overlap):** Stream A (`docker-investigator`), Stream B (`agent-investigator`), and Stream C (`ui-investigator`) edit strictly disjoint files. Preserve all uncommitted edits in `qwen_client/config.py`, `qwen_client/providers.py`, `qwen_client/rpc.py`, `tests/test_core_agent.py`, and `PRODUCT.md`.
- **Container hardening:** Keep `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 512`, `UID 10001`, `browser-seccomp.json`, `qwen-browser.apparmor`, `--shm-size 1g`, and `shell` stage untouched. Never expose `-p` TCP ports or pass LLM API keys to `Xvnc`/`matchbox-window-manager` or Chromium.
- **CSP & Zero-Build Frontend:** Preserve `default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `img-src 'self' data:`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `CORP/COOP: same-origin`, flat `/modules/<name>.js` routing, zero inline `<script>`/`style=`/`on*=`, zero `beforeunload`, zero `dom.js` imports in `state.js`/`flags.js`/`security_hints.js`, and zero `"ollama"`/`"caido"` strings in `web/`.
- **Telemetry & Privacy:** Never write VNC pixels/frames or raw `browser_type` secret text into `EventBus`, `_messages`, `ui_state.json`, or `export_chat()`.
- **Watchlist parity:** `qwen_ui_server/constants.py` `CLIENT_WATCH_FILES` must include `qwen_client/browser_proxy.py` (enforced by `tests/test_ui_server.py:2165-2170`).

## Review Focus

1. **Buffered HTTP upgrade tail (`BufferedReader` pipelined bytes vs empty socket deadlock):** Draining `rfile` on `/api/browser/ws` must yield already-buffered client bytes immediately without blocking when empty (never calling blocking `rfile.peek()` when the client waits for `RFB 003.008\n`) -> pinned in **Task C5**.
2. **Stuck `Context._currentTab` after Takeover tab switching:** Releasing Takeover after a user opens or switches tabs in Chromium must synchronize `@playwright/mcp` tab awareness (`browser_tabs(action="list")`) on the next resumed `browser_*` tool call -> pinned in **Task B5**.
3. **DNS-rebinding, obfuscated IPs & internal loopback port SSRF:** Browser traffic targeting `0177.0.0.1`, `2852039166`, DNS names that flip between public and `169.254.169.254`, or internal loopback ports (`proxy.port`, `QWEN_LLM_UDS_PORT`, `QWEN_UI_PORT`) must be rejected with `403` and connect by pinned validated IP -> pinned in **Task B1**.
4. **Takeover override over `Bypass Permissions` & in-flight approval race:** Enabling `set_browser_takeover` while `Bypass Permissions` is active or while an approval prompt is open must block `browser_*` tools in `waiting_takeover` (while allowing `bash`/`cancel`) until released -> pinned in **Task B4**.
5. **Approval keyboard shortcuts (`y`/`n`/`н`/`т`/`Escape`) & `inert` trap on `#browser-canvas`:** Pressing `y`/`n`/`н`/`т`/`Escape` inside focused `#browser-canvas` during `pending_approval` must go only to VNC, `Ctrl+Shift+Escape` must blur back to `#composer-input`, and mobile sidebar/modals must mark `#browser-pane` `inert` -> pinned in **Task C8**.

---

## Stream A (`docker-investigator`): Display/VNC Container & Host UDS Plumbing

**Stream A File Ownership:** `Dockerfile`, `start`, `run`, `qwen_ui_server/docker_ops.py`, new `tests/test_browser_container.py`.

### Task A1: `Dockerfile` & Container Entrypoint `start` + `run` CLI Parity

**Files:**
- Modify: `Dockerfile:35-55`
- Modify: `start:13-82`
- Modify: `run:28-73`
- Test: `tests/test_browser_container.py`

**Interfaces:**
- Consumes: `QWEN_VNC_SOCKET` (`/vnc/vnc.sock`), `QWEN_VNC_GEOMETRY` (default `1280x720`) passed by `docker_ops.py`
- Produces: Listening `/vnc/vnc.sock` (`0666`) + `DISPLAY=:99` (`Xvnc` + `matchbox-window-manager -use_titlebar yes`) before `exec /venv/bin/python /app/client.py "$@"`

- [ ] **Step 1: Write the failing test**

Create `tests/test_browser_container.py`:
```python
from pathlib import Path
import json
import os
import subprocess
from tests.conftest import REPO_ROOT


def test_dockerfile_client_has_xvnc_matchbox_vnc_dir_and_managed_policy_without_touching_shell():
    df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    shell_part, client_part = df.split("FROM base AS client", 1)
    client_only, _full_part = client_part.split("FROM client AS full", 1)
    assert "tigervnc-standalone-server" not in shell_part
    assert "matchbox-window-manager" not in shell_part
    assert "tigervnc-standalone-server" in client_only
    assert "matchbox-window-manager" in client_only
    assert "/vnc" in client_only
    assert "/etc/chromium/policies/managed" in client_only


def test_start_launches_xvnc_and_matchbox_with_sanitized_env_when_vnc_socket_set(tmp_path):
    sandbox_root = tmp_path / "rootfs"
    state_dir = sandbox_root / "state"
    snaps_dir = sandbox_root / "snapshots"
    vnc_dir = sandbox_root / "vnc"
    x11_dir = sandbox_root / "x11"
    bin_dir = tmp_path / "bin"
    for d in (sandbox_root, vnc_dir, x11_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)
    stub_client = sandbox_root / "client.py"
    stub_client.write_text("# stub\n", encoding="utf-8")

    env_log = tmp_path / "xvnc_env.log"
    args_log = tmp_path / "xvnc_args.log"
    wm_log = tmp_path / "wm_args.log"

    (bin_dir / "Xvnc").write_text(
        f"#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$*\" > {args_log}\n"
        f"env > {env_log}\n"
        f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{vnc_dir}/vnc.sock'); time.sleep(2)\" &\n"
        f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{x11_dir}/X99'); time.sleep(2)\" &\n"
        f"wait\n",
        encoding="utf-8",
    )
    os.chmod(bin_dir / "Xvnc", 0o755)
    (bin_dir / "matchbox-window-manager").write_text(
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > {wm_log}\nsleep 2\n", encoding="utf-8"
    )
    os.chmod(bin_dir / "matchbox-window-manager", 0o755)
    (bin_dir / "mock_python").write_text("#!/usr/bin/env bash\nprintf 'CLIENT_OK\\n'\n", encoding="utf-8")
    os.chmod(bin_dir / "mock_python", 0o755)

    start_src = (REPO_ROOT / "start").read_text(encoding="utf-8")
    remapped = (
        start_src.replace("/state", str(state_dir))
        .replace("/tmp/snapshots", str(snaps_dir))
        .replace("/tmp/.X11-unix", str(x11_dir))
        .replace("/tmp/.X99-lock", str(sandbox_root / "X99-lock"))
        .replace("/vnc", str(vnc_dir))
        .replace("/venv/bin/python", str(bin_dir / "mock_python"))
        .replace("/app/client.py", str(stub_client))
    )
    start_copy = tmp_path / "start_sandbox"
    start_copy.write_text(remapped, encoding="utf-8")
    os.chmod(start_copy, 0o755)

    # 1. Invalid QWEN_VNC_SOCKET outside /vnc/ fails before spawning Xvnc
    res_bad = subprocess.run(
        ["bash", str(start_copy), "--rpc"],
        env={**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin", "HOME": str(tmp_path / "home"), "QWEN_VNC_SOCKET": "/tmp/evil.sock"},
        capture_output=True, text=True, check=False,
    )
    assert res_bad.returncode == 1
    assert "QWEN_VNC_SOCKET" in res_bad.stderr

    # 2. Valid remapped VNC socket launches Xvnc + matchbox with stripped keys and clean RPC stdout
    res_ok = subprocess.run(
        ["bash", str(start_copy), "--rpc"],
        env={
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "HOME": str(tmp_path / "home"),
            "QWEN_VNC_SOCKET": f"{vnc_dir}/vnc.sock",
            "AIMLAPI_API_KEY": "sk-secret-must-not-leak",
        },
        capture_output=True, text=True, check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert res_ok.stdout.strip() == "CLIENT_OK"
    xvnc_args = args_log.read_text(encoding="utf-8")
    assert "-rfbunixmode 0666" in xvnc_args
    assert "-nolisten tcp" in xvnc_args
    assert "-SecurityTypes None" in xvnc_args
    assert "AIMLAPI_API_KEY" not in env_log.read_text(encoding="utf-8")
    assert "-use_titlebar yes" in wm_log.read_text(encoding="utf-8")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_container.py -v`
Expected: FAIL (`AssertionError` on `Dockerfile` missing `tigervnc-standalone-server` and `start` ignoring `QWEN_VNC_SOCKET`)

- [ ] **Step 3: Implement `Dockerfile`, `start`, and `run` help note**

1. In `Dockerfile:35-55` (`client` stage, **before `COPY qwen_client/`** to preserve layer order):
   - Add `tigervnc-standalone-server matchbox-window-manager` to the `apt-get install` list.
   - Ensure `/vnc` directory is created and owned by `10001:10001` (`mkdir -p /vnc && chown 10001:10001 /vnc`).
   - Install static Chromium managed policy `/etc/chromium/policies/managed/qwen.json` (`0644`) containing `{"URLBlocklist": ["file://*"]}` (`mkdir -p /etc/chromium/policies/managed`).
2. In `start:13-82` (`client` branch, after `QWEN_LLM_UDS_SOCKET` check and before `exec /venv/bin/python /app/client.py "$@"`):
   - When `[[ -n "${QWEN_VNC_SOCKET:-}" ]]`:
     - Validate `QWEN_VNC_SOCKET` matches `^/vnc/[A-Za-z0-9._-]+$` (no `..`, spaces, or non-`/vnc/` paths) and `[[ -d /vnc && -w /vnc ]]`, else error to `stderr` and `exit 1`.
     - Validate `QWEN_VNC_GEOMETRY` (default `1280x720`) matches `^[1-9][0-9]{2,3}x[1-9][0-9]{2,3}$`.
     - Clean stale `/tmp/.X99-lock`, `/tmp/.X11-unix/X99`, `"$QWEN_VNC_SOCKET"`.
     - Start `Xvnc :99 -rfbunixpath "$QWEN_VNC_SOCKET" -rfbunixmode 0666 -nolisten tcp -SecurityTypes None -AlwaysShared -geometry "${vnc_geom}" -depth 24 >/tmp/xvnc.log 2>&1 &` with `env -u AIMLAPI_API_KEY -u OPENAI_API_KEY -u LLM_API_KEY`.
     - Poll up to 4 s (`seq 1 80`, `sleep 0.05`) for `kill -0 "$xvnc_pid"`, `-S /tmp/.X11-unix/X99`, and `-S "$QWEN_VNC_SOCKET"`; on failure log tail of `/tmp/xvnc.log` to `stderr` and `exit 1`.
     - Export `DISPLAY=:99` and start `env -u AIMLAPI_API_KEY -u OPENAI_API_KEY -u LLM_API_KEY DISPLAY=:99 matchbox-window-manager -use_titlebar yes >/tmp/matchbox.log 2>&1 &`.
   - Ensure `Xvnc` and `matchbox-window-manager` NEVER write to container FD 1 (`stdout`), and never mention removed component names in `start` comments.
3. In `run:28-73` & `run:548-586`:
   - Keep `QWEN_XAUTH` validation intact when `QWEN_XAUTH` is explicitly supplied in CLI mode (preserving existing `tests/test_infra_security.py` coverage), and update `usage()` + `--login` warning when `QWEN_XAUTH` is unset to mention `./qwen-ui` for the built-in sandboxed VNC browser.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_browser_container.py tests/test_infra_security.py -k "dockerfile or start or xauth or seccomp" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add Dockerfile start run tests/test_browser_container.py
git commit -m "feat(docker): add Xvnc, matchbox-window-manager, /vnc dir, and file:// block policy"
```

---

### Task A2: Host-Isolated VNC UDS Helper & Docker Command Builder (`qwen_ui_server/docker_ops.py`)

**Files:**
- Modify: `qwen_ui_server/docker_ops.py:275-331,383-462,829-1022,1103-1122`
- Test: `tests/test_browser_container.py`

**Interfaces:**
- Consumes: `resolve_security_mode`, `validate_xauth_env`, `shutil`, `tempfile`
- Produces:
  - `class VncSocketDir`: `.parent_dir: str`, `.vnc_dir: str`, `.socket_path: str`, `.close() -> None`
  - `create_vnc_socket_dir(*, rootless: bool = False) -> VncSocketDir`
  - `SessionResources.vnc_socket_dir: VncSocketDir | None`
  - `cleanup_session_resources(..., vnc_socket_dir: VncSocketDir | None = None)`
  - `build_client_container_cmd(..., vnc_socket_dir: str | Path | None = None, blocked_ui_port: int | None = None)`

- [ ] **Step 1: Write the failing test**

Append to `tests/test_browser_container.py`:
```python
def test_create_vnc_socket_dir_permissions_and_cleanup(tmp_path, monkeypatch):
    from qwen_ui_server import docker_ops

    monkeypatch.setattr(docker_ops.tempfile, "mkdtemp", lambda prefix="": str(tmp_path / "qwen-vnc-1") if not (tmp_path / "qwen-vnc-1").exists() and not os.makedirs(tmp_path / "qwen-vnc-1") else str(tmp_path / "qwen-vnc-1"))
    monkeypatch.setattr(docker_ops.shutil, "which", lambda _name: None)
    vdir = docker_ops.create_vnc_socket_dir(rootless=True)
    assert os.stat(vdir.parent_dir).st_mode & 0o777 == 0o700
    assert os.stat(vdir.vnc_dir).st_mode & 0o777 == 0o777
    assert vdir.socket_path == os.path.join(vdir.vnc_dir, "vnc.sock")

    res = docker_ops.SessionResources(1)
    res.vnc_socket_dir = vdir
    res.cleanup_once()
    assert not Path(vdir.parent_dir).exists()


def test_build_client_container_cmd_vnc_replaces_xauth_and_disables_in_seccomp(tmp_path, monkeypatch):
    from qwen_ui_server.docker_ops import build_client_container_cmd, build_child_env
    from qwen_ui_server.constants import CLIENT_IMAGE_NAME

    xauth = tmp_path / "xauth"
    xauth.write_text("cookie", encoding="utf-8")
    os.chmod(xauth, 0o644)
    monkeypatch.setenv("QWEN_XAUTH", str(xauth))
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("QWEN_VNC_SOCKET", "/stale/vnc.sock")

    vnc_dir = tmp_path / "vnc"
    vnc_dir.mkdir()
    cmd_auto = build_client_container_cmd(
        base_dir=REPO_ROOT,
        scope_path=tmp_path / "SCOPE.md",
        client_name="c-vnc",
        ipc_vol="ipc-1",
        flags={"provider": "aimlapi", "login": True, "security": "auto"},
        apparmor_loaded=False,
        apparmor_enabled=True,
        selinux_enforcing=True,
        client_image=CLIENT_IMAGE_NAME,
        vnc_socket_dir=vnc_dir,
        blocked_ui_port=8765,
    )
    assert f"{vnc_dir}:/vnc:rw,z" in cmd_auto
    assert "QWEN_VNC_SOCKET=/vnc/vnc.sock" in cmd_auto
    assert "DISPLAY=:99" in cmd_auto
    assert "QWEN_UI_PORT=8765" in cmd_auto
    assert f"{xauth}:/xauth:ro,z" not in cmd_auto
    assert "XAUTHORITY=/xauth" not in cmd_auto
    assert "qwen-profiles:/state/profiles" in cmd_auto

    cmd_seccomp = build_client_container_cmd(
        base_dir=REPO_ROOT,
        scope_path=tmp_path / "SCOPE.md",
        client_name="c-sec",
        ipc_vol="ipc-2",
        flags={"provider": "aimlapi", "login": True, "security": "seccomp"},
        apparmor_loaded=False,
        apparmor_enabled=False,
        selinux_enforcing=False,
        client_image=CLIENT_IMAGE_NAME,
        vnc_socket_dir=vnc_dir,
    )
    assert "QWEN_VNC_SOCKET=/vnc/vnc.sock" not in cmd_seccomp
    assert f"{vnc_dir}:/vnc:rw" not in cmd_seccomp
    assert f"{xauth}:/xauth:ro" in cmd_seccomp

    env_out = build_child_env(provider="aimlapi", model="", base_url="", api_key_override=None)
    assert "QWEN_VNC_SOCKET" not in env_out
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_container.py -v`
Expected: FAIL with `AttributeError: module 'qwen_ui_server.docker_ops' has no attribute 'create_vnc_socket_dir'`

- [ ] **Step 3: Implement `VncSocketDir`, `create_vnc_socket_dir`, `SessionResources.vnc_socket_dir`, and `build_client_container_cmd` / `build_child_env` updates in `qwen_ui_server/docker_ops.py`**

1. Add `VncSocketDir` and `create_vnc_socket_dir(*, rootless: bool = False) -> VncSocketDir` near `LoopbackUdsRelay` (`docker_ops.py:105-273`):
   - Outer dir `0o700`, inner `vnc/` dir `0o700` + `setfacl -m u:10001:rwx` when `not rootless` and `setfacl` succeeds, else `0o777`.
   - On failure inside `create_vnc_socket_dir`, remove `parent_dir` and re-raise.
2. Extend `SessionResources` (`docker_ops.py:275-330`) and `cleanup_session_resources` (`docker_ops.py:383-461`) with optional `vnc_socket_dir: VncSocketDir | None = None` so `close()` runs during cleanup.
3. Extend `build_client_container_cmd` (`docker_ops.py:829-1022`) with optional `vnc_socket_dir: str | Path | None = None` and `blocked_ui_port: int | None = None`:
   - Embedded VNC active iff `vnc_socket_dir is not None and eff_sec != "seccomp"`.
   - When active: mount `-v f"{vnc_socket_dir}:/vnc:{rw_opt}"` (`rw,z` when `selinux_enforcing` else `rw`), pass `-e DISPLAY=:99`, `-e QWEN_VNC_SOCKET=/vnc/vnc.sock`, and skip `validate_xauth_env` + `--login` headless warning.
   - When inactive (`vnc_socket_dir is None` or `eff_sec == "seccomp"`): preserve existing `validate_xauth_env` fallback.
   - When `blocked_ui_port is not None`: add `-e f"QWEN_UI_PORT={int(blocked_ui_port)}"`.
4. Strip `QWEN_VNC_SOCKET`, `QWEN_VNC_GEOMETRY`, and `QWEN_UI_PORT` in `build_child_env` (`docker_ops.py:1108-1120`).

- [ ] **Step 4: Run tests to verify Stream A + existing infra tests pass**

Run: `pytest tests/test_browser_container.py tests/test_infra_security.py tests/test_ui_server.py -k "browser_container or xauth or seccomp or active_provider_only" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/docker_ops.py tests/test_browser_container.py
git commit -m "feat(docker_ops): manage host-isolated /vnc UDS dir and embed VNC flags"
```

---

## Stream B (`agent-investigator`): SSRF/Scope Browser Proxy, Chromium Launch & Takeover Lock

**Stream B File Ownership:** new `qwen_client/browser_proxy.py`, `qwen_client/mcp_tools.py`, `qwen_client/app.py`, `qwen_client/rpc_protocol.py`, `qwen_client/approval.py`, `qwen_client/raw_http_guard.py`, new `tests/test_browser_proxy_and_takeover.py`.

### Task B1: In-Container Asyncio HTTP/CONNECT SSRF & Internal-Port Proxy (`qwen_client/browser_proxy.py`)

**Files:**
- Create: `qwen_client/browser_proxy.py`
- Test: `tests/test_browser_proxy_and_takeover.py`

**Interfaces:**
- Consumes: `qwen_common` (`BLOCKED_METADATA_HOSTS`, `SSRF_BLOCKED_CATEGORIES`, `parse_ip_literal`, `unwrap_ip_address`, `try_classify_ip_address`, `strip_host_brackets_and_zone`)
- Produces:
  - `class BrowserFilterProxy`:
    - `__init__(self, *, blocked_loopback_ports: Iterable[int] = (), host: str = "127.0.0.1", port: int = 0)`
    - `async def start(self) -> int` (binds ephemeral port, updates `self.port`, blocks `self.port` on loopback)
    - `async def aclose(self) -> None`
    - `def resolve_and_validate_target(self, host: str, port: int) -> tuple[str | None, str | None]` (also async DNS wrapper using `loop.getaddrinfo`)

- [ ] **Step 1: Write the failing test**

Create `tests/test_browser_proxy_and_takeover.py`:
```python
import asyncio
import socket
import pytest


def test_browser_proxy_blocks_ssrf_obfuscated_rebinding_and_internal_ports(monkeypatch):
    from qwen_client.browser_proxy import BrowserFilterProxy

    async def _run():
        # Start a local target echo HTTP server on loopback to simulate an allowed local lab app
        async def echo_handler(reader, writer):
            req = await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
            writer.close()

        target_srv = await asyncio.start_server(echo_handler, "127.0.0.1", 0)
        target_port = target_srv.sockets[0].getsockname()[1]

        # Rebinding DNS sequence: first call returns public, later check / multi-A returns metadata IP
        async def fake_getaddrinfo(host, port, **_kw):
            if host == "rebind.test":
                return [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
                ]
            if host == "localhost":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)

        proxy = BrowserFilterProxy(blocked_loopback_ports=(11434, 8765))
        pport = await proxy.start()
        try:
            async def send_raw(raw_req: bytes) -> bytes:
                r, w = await asyncio.open_connection("127.0.0.1", pport)
                w.write(raw_req)
                await w.drain()
                data = await r.read(4096)
                w.close()
                return data

            # Allowed loopback lab target succeeds
            ok_resp = await send_raw(f"GET http://127.0.0.1:{target_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode())
            assert ok_resp.startswith(b"HTTP/1.1 200 OK") and ok_resp.endswith(b"OK")

            # Blocked cases: metadata, obfuscated IP, DNS rebinding/mixed-A, proxy self-port, LLM UDS port, UI port
            for bad_req in (
                b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
                b"GET http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1\r\nHost: metadata.google.internal\r\n\r\n",
                b"GET http://0177.0.0.1:80/ HTTP/1.1\r\nHost: 0177.0.0.1\r\n\r\n",
                b"GET http://2852039166/latest/ HTTP/1.1\r\nHost: 2852039166\r\n\r\n",
                b"CONNECT rebind.test:443 HTTP/1.1\r\nHost: rebind.test:443\r\n\r\n",
                b"CONNECT 127.0.0.1:11434 HTTP/1.1\r\nHost: 127.0.0.1:11434\r\n\r\n",
                b"GET http://localhost:8765/api/state HTTP/1.1\r\nHost: localhost:8765\r\n\r\n",
                f"CONNECT 127.0.0.1:{pport} HTTP/1.1\r\nHost: 127.0.0.1:{pport}\r\n\r\n".encode(),
            ):
                resp = await send_raw(bad_req)
                assert b"403 Forbidden" in resp, f"Expected 403 for {bad_req!r}, got {resp!r}"
        finally:
            await proxy.aclose()
            target_srv.close()
            await target_srv.wait_closed()

    asyncio.run(_run())
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_browser_proxy_blocks_ssrf_obfuscated_rebinding_and_internal_ports -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'qwen_client.browser_proxy'`

- [ ] **Step 3: Implement `BrowserFilterProxy` in `qwen_client/browser_proxy.py`**

Implement `BrowserFilterProxy`:
- Bind `asyncio.start_server(..., "127.0.0.1", port)` in `start()`, record `self.port = srv.sockets[0].getsockname()[1]`, and automatically include `self.port` in `self._blocked_loopback_ports` alongside any ports from args/`QWEN_LLM_UDS_PORT`/`QWEN_UI_PORT`.
- Validate host/port:
  - Reject `BLOCKED_METADATA_HOSTS` and `.metadata.google.internal`/`.metadata.goog`.
  - If `parse_ip_literal(host)` matches: reject `not is_canonical` (obfuscated IP literal), unwrap IPv4-mapped IPv6, reject `category in SSRF_BLOCKED_CATEGORIES`, reject `category == "loopback"` when `port in self._blocked_loopback_ports`.
  - Otherwise resolve via `loop.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)`, validate **every** returned IP with the exact same rule, and return the **first validated pinned IP** to pass directly to `asyncio.open_connection(pinned_ip, port)`.
- Handle `CONNECT host:port`: open connection to `(pinned_ip, port)`, reply `HTTP/1.1 200 Connection Established\r\n\r\n`, and relay bidirectionally until EOF/close.
- Handle plain HTTP (`METHOD http://... HTTP/1.x`): validate target URL scheme `http`, no userinfo, resolve & pin IP, rewrite request line to origin-form path+query, drop `Proxy-Connection`/`Proxy-Authorization`, preserve `Upgrade`/`Connection: Upgrade` for WebSocket or force `Connection: close`, forward headers + body and relay upstream response.
- Return `403 Forbidden` text response on security rejections and `502 Bad Gateway` on upstream connect/DNS failures.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_browser_proxy_blocks_ssrf_obfuscated_rebinding_and_internal_ports -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_client/browser_proxy.py tests/test_browser_proxy_and_takeover.py
git commit -m "feat(agent): add in-container asyncio SSRF and internal-port browser proxy"
```

---

### Task B2: `SCOPE.md` Target Enforcement on LLM `browser_navigate` & `browser_tabs` (`qwen_client/raw_http_guard.py`)

**Files:**
- Modify: `qwen_client/raw_http_guard.py:21,488-513`
- Test: `tests/test_browser_proxy_and_takeover.py`

**Interfaces:**
- Consumes: `scope_has_active_targets`, `assessment_url_in_scope_targets` (`qwen_client/scope_policy.py`), `check_single_url_value`, `split_http_url` (`qwen_client/ssrf_guard.py`)
- Produces: Updated `validate_tool_target_url(tool_name: str, args: dict, *, scope_text: str = "") -> str | None`

- [ ] **Step 1: Write the failing test**

Append to `tests/test_browser_proxy_and_takeover.py`:
```python
def test_validate_tool_target_url_enforces_scope_targets_for_browser_navigate_and_tabs():
    from qwen_client.raw_http_guard import validate_tool_target_url

    scoped = "# Scope\n\n## Разрешённые цели\n- https://target.example:8443/app\n"
    assert validate_tool_target_url("browser_navigate", {"url": "https://target.example:8443/app/login"}, scope_text=scoped) is None
    assert validate_tool_target_url("browser_navigate", {"url": "about:blank"}, scope_text=scoped) is None
    err = validate_tool_target_url("browser_navigate", {"url": "https://evil.example/"}, scope_text=scoped)
    assert err is not None and "Разрешённые цели" in err

    err_tab = validate_tool_target_url("browser_tabs", {"action": "new", "url": "https://evil.example/"}, scope_text=scoped)
    assert err_tab is not None and "Разрешённые цели" in err_tab
    assert validate_tool_target_url("browser_tabs", {"action": "list"}, scope_text=scoped) is None
    # Empty/no-target-section SCOPE.md still permits non-SSRF targets
    assert validate_tool_target_url("browser_navigate", {"url": "https://any.example/"}, scope_text="Free text without target header") is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_validate_tool_target_url_enforces_scope_targets_for_browser_navigate_and_tabs -v`
Expected: FAIL (`AssertionError: assert None is not None`)

- [ ] **Step 3: Update `qwen_client/raw_http_guard.py`**

1. Update `_URL_GUARDED_TOOLS = frozenset({"browser_navigate", "browser_tabs", "assessment_run"})` (`raw_http_guard.py:21`).
2. In `validate_tool_target_url` (`raw_http_guard.py:488-513`):
   - For `"browser_tabs"`, only inspect URL fields when present and non-empty (e.g. `action="new"` with `"url"`).
   - After `check_single_url_value` passes, if `scope_has_active_targets(scope_text)`:
     parse via `split_http_url(tool_name, raw_val, allow_about_blank=allow_blank, require_safe_path=False)`; if not `is_blank` and `parsed is not None` and `not assessment_url_in_scope_targets(parsed, scope_text)`, return `"Ошибка безопасности: URL отсутствует в разделе «Разрешённые цели» файла SCOPE.md."`.

- [ ] **Step 4: Run tests to verify pass + no regressions in `test_core_agent.py`**

Run: `pytest tests/test_browser_proxy_and_takeover.py tests/test_core_agent.py -k "browser_navigate or validate_tool_target_url or scope" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_client/raw_http_guard.py tests/test_browser_proxy_and_takeover.py
git commit -m "feat(security): enforce SCOPE.md allowed targets on browser_navigate and browser_tabs"
```

---

### Task B3: `@playwright/mcp` Launch Config, Headed Profiles & Stale Lock Cleanup (`qwen_client/mcp_tools.py`)

**Files:**
- Modify: `qwen_client/mcp_tools.py:36-56,233-239`
- Test: `tests/test_browser_proxy_and_takeover.py`

**Interfaces:**
- Consumes: `PROFILES_DIR`, `PLAYWRIGHT_CLI_PATH` (`qwen_client/config.py`)
- Produces:
  - `build_playwright_args(cur, *, proxy_port: int | None = None, config_path: str | Path | None = None, virtual_display: bool | None = None) -> list[str]`
  - `write_playwright_config(path: Path) -> Path`
  - `prepare_ephemeral_profile(profile_dir: Path = Path("/tmp/pw-profile")) -> Path`
  - `sync_tabs_after_takeover(registry: dict, *, timeout: float | None = None, reconnect_cb=None) -> str | None`

- [ ] **Step 1: Write the failing test**

Append to `tests/test_browser_proxy_and_takeover.py`:
```python
import json, types


def test_playwright_args_virtual_display_always_uses_user_data_dir_and_proxy(tmp_path, monkeypatch):
    from qwen_client import mcp_tools

    monkeypatch.setenv("QWEN_VNC_SOCKET", "/vnc/vnc.sock")
    monkeypatch.setenv("DISPLAY", ":99")
    cfg = mcp_tools.write_playwright_config(tmp_path / "pw-cfg.json")
    cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
    assert "--start-maximized" in cfg_data["browser"]["launchOptions"]["args"]
    assert "--window-position=0,0" in cfg_data["browser"]["launchOptions"]["args"]

    args_anon = mcp_tools.build_playwright_args(types.SimpleNamespace(login=False), proxy_port=41234, config_path=cfg)
    assert "--isolated" not in args_anon
    assert "--headless" not in args_anon
    assert args_anon[args_anon.index("--user-data-dir") + 1] == "/tmp/pw-profile"
    assert args_anon[args_anon.index("--proxy-server") + 1] == "http://127.0.0.1:41234"
    assert args_anon[args_anon.index("--config") + 1] == str(cfg)

    args_login = mcp_tools.build_playwright_args(types.SimpleNamespace(login=True), proxy_port=41234, config_path=cfg)
    assert "--isolated" not in args_login
    assert "--headless" not in args_login
    assert args_login[args_login.index("--user-data-dir") + 1].endswith("/logged-in")

    prof = tmp_path / "pw-profile"
    prof.mkdir()
    for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        (prof / stale).write_text("x", encoding="utf-8")
    mcp_tools.prepare_ephemeral_profile(prof)
    for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        assert not (prof / stale).exists()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_playwright_args_virtual_display_always_uses_user_data_dir_and_proxy -v`
Expected: FAIL (`AttributeError: module 'qwen_client.mcp_tools' has no attribute 'write_playwright_config'`)

- [ ] **Step 3: Implement updated `build_playwright_args`, `write_playwright_config`, `prepare_ephemeral_profile`, and `sync_tabs_after_takeover` in `qwen_client/mcp_tools.py`**

1. Keep default call `build_playwright_args(cur)` (when `QWEN_VNC_SOCKET` unset and `virtual_display=None`) 100% compatible with `tests/test_core_agent.py:719-732` (`--isolated` when `not cur.login`).
2. When `is_virtual_display` (`virtual_display` if not None else `bool((os.getenv("QWEN_VNC_SOCKET") or "").strip())`):
   - Never pass `--isolated` and never pass `--headless`.
   - Use `--user-data-dir` (`/state/profiles/logged-in` via `PROFILES_DIR` when `cur.login`, else `/tmp/pw-profile`).
3. Append `--proxy-server http://127.0.0.1:<proxy_port>` when `proxy_port is not None`, and `--config <config_path>` when `config_path is not None`.
4. Add `write_playwright_config(path: Path) -> Path` writing `{"browser": {"launchOptions": {"args": ["--start-maximized", "--window-position=0,0"]}}}` with `0o600`.
5. Add `prepare_ephemeral_profile(profile_dir: Path = Path("/tmp/pw-profile")) -> Path` (`mkdir(parents=True, exist_ok=True)`, `chmod 0o700`, unlink `SingletonLock`/`SingletonSocket`/`SingletonCookie`).
6. Add `async def sync_tabs_after_takeover(registry: dict, *, timeout: float | None = None, reconnect_cb=None) -> str | None`:
   - If `"browser_tabs"` not in `registry` or `registry["browser_tabs"][0] is None`: return `None`.
   - Call `call_mcp_tool(registry, "browser_tabs", {"action": "list"}, timeout=timeout, reconnect_cb=reconnect_cb)`; on success return trimmed tab list string, else `None`.
7. Export new helpers in `__all__`.

- [ ] **Step 4: Run tests to verify pass + `test_core_agent.py` parity**

Run: `pytest tests/test_browser_proxy_and_takeover.py tests/test_core_agent.py -k "playwright_args or virtual_display" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_client/mcp_tools.py tests/test_browser_proxy_and_takeover.py
git commit -m "feat(mcp): configure Playwright user-data-dir, proxy-server, window maximization, and tab sync"
```

---

### Task B4: Takeover Stdin Command & Execution Lock (`qwen_client/rpc_protocol.py`, `qwen_client/approval.py`)

**Files:**
- Modify: `qwen_client/rpc_protocol.py:152-360,552-565`
- Modify: `qwen_client/approval.py:222-300,406-433`
- Test: `tests/test_browser_proxy_and_takeover.py`

**Interfaces:**
- Consumes: `_rpc_emit`, `_AsyncStdinDispatcher` (`qwen_client/rpc_protocol.py`)
- Produces:
  - `_apply_set_browser_takeover(msg: dict, takeover_state: dict | None) -> bool`
  - `_AsyncStdinDispatcher.takeover_state: dict` (`{"enabled": False, "needs_tab_sync": False}`)
  - `_AsyncStdinDispatcher.wait_for_takeover_release() -> bool`
  - `_wait_if_browser_takeover(name: str, reader, *, is_rpc: bool) -> bool` in `qwen_client/approval.py`

- [ ] **Step 1: Write the failing test**

Append to `tests/test_browser_proxy_and_takeover.py`:
```python
import io


def test_takeover_blocks_browser_tools_even_with_bypass_while_allowing_bash(monkeypatch):
    from qwen_client import approval as qapp_mod
    from qwen_client import rpc_protocol as qrp

    emitted = []
    monkeypatch.setattr(qrp, "_rpc_emit", emitted.append)
    monkeypatch.setattr(qapp_mod, "_default_rpc_emit", emitted.append)

    class _QueueReader:
        def __init__(self):
            self.q = asyncio.Queue()

        async def readline(self):
            return await self.q.get()

    async def _run():
        qr = _QueueReader()
        disp = qrp._AsyncStdinDispatcher(qr, {"enabled": True})
        disp.start()
        try:
            # Enable takeover before browser_click with bypass enabled
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":true}\n')
            await asyncio.sleep(0.02)
            assert disp.takeover_state["enabled"] is True
            assert {"event": "browser_takeover_changed", "enabled": True} in emitted

            called = []

            async def call_fn(name, args):
                called.append((name, args))
                return "ok", False

            # bash MUST NOT be blocked by browser takeover
            bash_msg, quit_bash = await qapp_mod.handle_tool_call(
                {"id": "c_bash", "function": {"name": "bash", "arguments": {"command": "id"}}},
                1, 0, {"bash": (None, {})}, call_fn,
                is_rpc=True, reader=disp, history_bytes=0, bypass_state={"enabled": True}, scope_text="",
            )
            assert not quit_bash and bash_msg["content"] == "ok"

            # browser_click MUST wait in waiting_takeover even under bypass_state={"enabled": True}
            browser_task = asyncio.create_task(
                qapp_mod.handle_tool_call(
                    {"id": "c_br", "function": {"name": "browser_click", "arguments": {"element": "btn"}}},
                    1, 1, {"browser_click": (None, {})}, call_fn,
                    is_rpc=True, reader=disp, history_bytes=0, bypass_state={"enabled": True}, scope_text="",
                )
            )
            await asyncio.sleep(0.03)
            assert not browser_task.done()
            assert ("browser_click", {"element": "btn"}) not in called
            assert {"event": "status", "state": "waiting_takeover"} in emitted

            # Release takeover -> resumes, sets needs_tab_sync, and executes
            await qr.q.put('{"cmd":"set_browser_takeover","enabled":false}\n')
            br_msg, quit_br = await asyncio.wait_for(browser_task, timeout=1.0)
            assert not quit_br and br_msg["content"] == "ok"
            assert disp.takeover_state["needs_tab_sync"] is True
            assert ("browser_click", {"element": "btn"}) in called
        finally:
            await qr.q.put("")
            await disp.close()

    asyncio.run(_run())
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_takeover_blocks_browser_tools_even_with_bypass_while_allowing_bash -v`
Expected: FAIL (`AttributeError: '_AsyncStdinDispatcher' object has no attribute 'takeover_state'`)

- [ ] **Step 3: Implement `set_browser_takeover` in `qwen_client/rpc_protocol.py` and Takeover lock in `qwen_client/approval.py`**

1. In `qwen_client/rpc_protocol.py`:
   - Add `_apply_set_browser_takeover(msg: dict, takeover_state: dict | None) -> bool`: reject non-bool with `_rpc_emit({"event": "error", "message": "Invalid set_browser_takeover 'enabled': expected boolean"})`; update `takeover_state["enabled"]`; when transitioning `True -> False` set `takeover_state["needs_tab_sync"] = True`; emit `{"event": "browser_takeover_changed", "enabled": enabled}`.
   - Add `takeover_state: dict | None = None` to `_AsyncStdinDispatcher.__init__` (creating `{"enabled": False, "needs_tab_sync": False}` when omitted) + `self.takeover_event = asyncio.Event()` + `@property def takeover_state`.
   - Handle `cmd == "set_browser_takeover"` in `_reader_loop` out-of-band (`_apply_set_browser_takeover`, `self.takeover_event.set()`, `continue`).
   - Add `async def wait_for_takeover_release(self) -> bool` waiting on `{takeover_event.wait(), quit_event.wait()}` while `self._takeover_state.get("enabled")` (clearing `takeover_event` before `asyncio.wait`; returning `False` on `quit_event`/`eof_event` and `True` once released).
   - Export `_apply_set_browser_takeover` in `__all__`.
2. In `qwen_client/approval.py`:
   - Add `async def _wait_if_browser_takeover(name: str, reader, *, is_rpc: bool) -> bool`: if `is_rpc and name.startswith("browser_") and reader is not None and getattr(reader, "takeover_state", {}).get("enabled")`, call `_emit_rpc({"event": "status", "state": "waiting_takeover"})` and `return await reader.wait_for_takeover_release()`, else return `True`.
   - Call `_wait_if_browser_takeover` at the start of `_authorize_tool_call` (before `bypass_state` and `_wait_for_approval`) AND in `handle_tool_call` right after `if allow:` and before `_execute_approved_tool` (returning `(None, True)` if `not ok`). Note: keep `_emit_rpc({"event": "status", "state": "running_tool"})` right before `_execute_approved_tool`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_browser_proxy_and_takeover.py tests/test_core_agent.py -k "takeover or bypass or approval" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_client/rpc_protocol.py qwen_client/approval.py tests/test_browser_proxy_and_takeover.py
git commit -m "feat(agent): add set_browser_takeover RPC command and browser_* execution lock"
```

---

### Task B5: Wire `BrowserFilterProxy`, Eager Chromium Start & Post-Takeover Tab Sync (`qwen_client/app.py`)

**Files:**
- Modify: `qwen_client/app.py:275-346,424-464`
- Test: `tests/test_browser_proxy_and_takeover.py`

**Interfaces:**
- Consumes: `BrowserFilterProxy` (`qwen_client/browser_proxy.py`), `build_playwright_args`, `write_playwright_config`, `prepare_ephemeral_profile`, `sync_tabs_after_takeover` (`qwen_client/mcp_tools.py`), `get_assessment_dispatcher` (`qwen_client/rpc_protocol.py`)
- Produces: Integrated `main()` runtime with proxy lifecycle, eager Chromium start when `QWEN_VNC_SOCKET` is set, and post-takeover tab synchronization inside `call_detailed`.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_browser_proxy_and_takeover.py`:
```python
import client


def test_app_main_starts_proxy_eagerly_launches_browser_and_syncs_tabs_after_takeover(tmp_path, monkeypatch):
    from qwen_client import app as qapp
    from qwen_client import rpc_protocol as qrp

    monkeypatch.setenv("QWEN_VNC_SOCKET", "/vnc/vnc.sock")
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setenv("AIMLAPI_API_KEY", "sk-test")

    recorded_pw_args = []
    tool_calls = []

    class _FakeTransport:
        def __init__(self, label):
            self.label = label

        async def __aenter__(self):
            return (None, None)

        async def __aexit__(self, *a):
            return False

    class _FakeSession:
        def __init__(self, *_a):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def initialize(self):
            return None

        async def list_tools(self):
            return types.SimpleNamespace(
                tools=[
                    types.SimpleNamespace(name="bash", description="sh", inputSchema={}),
                    types.SimpleNamespace(name="browser_navigate", description="nav", inputSchema={}),
                    types.SimpleNamespace(name="browser_snapshot", description="snap", inputSchema={}),
                    types.SimpleNamespace(name="browser_tabs", description="tabs", inputSchema={}),
                ]
            )

        async def call_tool(self, name, args=None):
            tool_calls.append((name, dict(args or {})))
            if name == "browser_tabs":
                txt = "- 0: (current) [Login](https://app.test/)\n- 1: [NewTab](https://app.test/dash)"
            else:
                txt = "snapshot-ok"
            return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=txt)])

    prepare_calls = 0

    def spy_prepare_ephemeral_profile(*_a, **_kw):
        nonlocal prepare_calls
        prepare_calls += 1

    def fake_stdio(params):
        if params.command == "node":
            recorded_pw_args.extend(params.args)
            assert "HOME" in (params.env or {})
        return _FakeTransport("Shell" if params.command == "socat" else "Playwright")

    async def fake_run_rpc(cur, registry, chat_fn, call_fn, **_kw):
        disp = types.SimpleNamespace(takeover_state={"enabled": False, "needs_tab_sync": True})
        tok = qrp.set_assessment_dispatcher(disp)
        try:
            # Calling browser_tabs(action="list") after takeover clears needs_tab_sync without a duplicate tab-list call
            calls_before = len(tool_calls)
            list_out, list_err = await call_fn("browser_tabs", {"action": "list"})
            assert list_err is False
            assert "NewTab" in list_out
            assert len(tool_calls) == calls_before + 1
            assert disp.takeover_state["needs_tab_sync"] is False

            # Any other browser_* tool triggers sync_tabs_after_takeover once and appends tab context
            disp.takeover_state["needs_tab_sync"] = True
            calls_before = len(tool_calls)
            out, is_err = await call_fn("browser_snapshot", {})
            assert is_err is False
            assert "snapshot-ok" in out
            assert "NewTab" in out
            assert len(tool_calls) == calls_before + 2
            assert disp.takeover_state["needs_tab_sync"] is False

            # Simulate reconnect of "Shell": must not touch Playwright's ephemeral profile directory
            calls_before_shell = prepare_calls
            shell_entry = registry["shell_exec"] if "shell_exec" in registry else next(
                v for k, v in registry.items() if not k.startswith("browser_")
            )
            async with shell_entry.server.transport_factory():
                pass
            assert prepare_calls == calls_before_shell

            # Re-entering Playwright's transport_factory (used on Playwright reconnect after stop) cleans profile
            pw_entry = registry["browser_snapshot"]
            async with pw_entry.server.transport_factory():
                pass
            assert prepare_calls == calls_before_shell + 1
        finally:
            qrp.reset_assessment_dispatcher(tok)

    monkeypatch.setattr(qapp, "prepare_ephemeral_profile", spy_prepare_ephemeral_profile)
    monkeypatch.setattr(client, "stdio_client", fake_stdio)
    monkeypatch.setattr(client, "ClientSession", _FakeSession)
    monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
    monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())

    rc = asyncio.run(qapp.main(client.build_parser().parse_args(["--rpc"])))
    assert rc == 0
    assert prepare_calls >= 1
    assert "--proxy-server" in recorded_pw_args
    assert "--config" in recorded_pw_args
    assert any(name in ("browser_tabs", "browser_navigate") for name, _ in tool_calls)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_browser_proxy_and_takeover.py::test_app_main_starts_proxy_eagerly_launches_browser_and_syncs_tabs_after_takeover -v`
Expected: FAIL (`AssertionError: assert '--proxy-server' in ...`)

- [ ] **Step 3: Integrate `BrowserFilterProxy`, `HOME` env, config/profile lifecycle, eager warm-up, and tab sync into `qwen_client/app.py`**

1. In `main()` (`app.py:275-346`):
   - Compute `is_virtual_display = bool((os.getenv("QWEN_VNC_SOCKET") or "").strip())`.
   - Start `BrowserFilterProxy` (collecting blocked loopback ports from `QWEN_LLM_UDS_PORT` and `QWEN_UI_PORT`) and register `stack.push_async_callback(browser_proxy.aclose)`.
   - Write `/tmp/pw-mcp-config-{os.getpid()}.json` via `write_playwright_config` when `is_virtual_display` and register unlink cleanup in `stack`.
   - Call `prepare_ephemeral_profile()` strictly inside `"Playwright"`'s `transport_factory` when `is_virtual_display and not getattr(cur, "login", False)` — NEVER inside the shared `reconnect_for_tool()` wrapper, because `reconnect_for_tool` is shared with `"Shell"` and runs before `_stop_server_handle`; placing it inside `"Playwright"`'s `transport_factory` guarantees Chromium has already stopped before `/tmp/pw-profile` is recreated on both initial launch and Playwright reconnect, and prevents `"Shell"` reconnects from touching the running browser's `SingletonLock`.
   - Include `"HOME"` in `pass_env` inside `local()`.
   - Build `pw_args = build_playwright_args(cur, proxy_port=browser_proxy.port, config_path=pw_config_path)`.
2. Right after `register_server("Playwright", ...)` when `is_virtual_display and not is_check and not getattr(cur, "test", False)`:
   - Run eager warm-up (`browser_tabs({"action": "list"})` if `"browser_tabs"` in `registry` else `browser_navigate({"url": "about:blank"})`) under a short bounded timeout (e.g. `10.0` s), catching non-fatal errors cleanly so startup continues.
3. In `call_detailed(n, d)` (`app.py:440-460`):
   - Before invoking `call_mcp_tool` when `n.startswith("browser_")`, inspect `disp = get_assessment_dispatcher()`: if `disp is not None` and `getattr(disp, "takeover_state", {}).get("needs_tab_sync")`:
     - Clear `disp.takeover_state["needs_tab_sync"] = False`.
     - If `n == "browser_tabs" and (d or {}).get("action") == "list"`, skip `sync_tabs_after_takeover` (the tool call itself returns the current tabs, avoiding a duplicate `browser_tabs` call).
     - Otherwise run `tabs_info = await sync_tabs_after_takeover(registry, timeout=resolved_timeout, reconnect_cb=reconnect_for_tool)`.
     - After `out, is_err = await call_mcp_tool(...)`, if `tabs_info` and `n != "browser_tabs"` and not `is_err`, append `f"\n\n[После ручного управления — актуальные вкладки браузера:\n{tabs_info}\nПри необходимости выберите вкладку через browser_tabs(action=\"select\", index=...) и обновите browser_snapshot.]"` to `out`.

- [ ] **Step 4: Run tests to verify Stream B + existing `test_core_agent.py` pass**

Run: `pytest tests/test_browser_proxy_and_takeover.py tests/test_core_agent.py tests/test_assessment_chat.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_client/app.py tests/test_browser_proxy_and_takeover.py
git commit -m "feat(app): wire browser proxy, eager Chromium launch, and post-takeover tab sync"
```

---

## Stream C (`ui-investigator`): Host WS Proxy, Session Supervisor & Canvas RFB Viewer

**Stream C File Ownership:** `qwen_ui_server/constants.py`, `qwen_ui_server/controller.py`, `qwen_ui_server/rpc_reducer.py`, `qwen_ui_server/session_supervisor.py`, `qwen_ui_server/http_server.py`, `web/index.html`, `web/styles/workbench.css`, `web/app.js`, `web/modules/{vnc_client.js,browser_pane.js,dom.js,constants.js,state.js,transport.js,views.js,actions.js,utils.js,modals.js}`, `tests/test_ui_server.py`, `tests/test_frontend_contract.py`, `tests/test_web_unit.mjs`.

*(Note: Tasks C1–C3 and C6–C8 are completely independent of Stream A/B; Task C4 consumes Stream A's `docker_ops.py` (`VncSocketDir`, `create_vnc_socket_dir`, `build_client_container_cmd(..., vnc_socket_dir=..., blocked_ui_port=...)`), and `constants.py` includes Stream B's `qwen_client/browser_proxy.py` in `CLIENT_WATCH_FILES`.)*

### Task C1: Constants & `CLIENT_WATCH_FILES` (`qwen_ui_server/constants.py`)

**Files:**
- Modify: `qwen_ui_server/constants.py:40-88`
- Test: `tests/test_ui_server.py`

**Interfaces:**
- Produces: `MAX_BROWSER_WS_CLIENTS = 4`, `MAX_WS_FRAME_BYTES = 16 * 1024 * 1024`, `WS_TICKET_TTL_SECONDS = 30.0`, and `"qwen_client/browser_proxy.py"` in `CLIENT_WATCH_FILES`.

- [ ] **Step 1: Write the failing test**

Add to `tests/test_ui_server.py`:
```python
def test_browser_ws_constants_and_watch_files():
    from qwen_ui_server import constants as c
    assert c.MAX_BROWSER_WS_CLIENTS == 4
    assert c.MAX_WS_FRAME_BYTES == 16 * 1024 * 1024
    assert c.WS_TICKET_TTL_SECONDS == 30.0
    assert "qwen_client/browser_proxy.py" in c.CLIENT_WATCH_FILES
    assert "qwen_client/browser_proxy.py" in c.WATCH_FILES
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_ui_server.py::test_browser_ws_constants_and_watch_files -v`
Expected: FAIL with `AttributeError`

- [ ] **Step 3: Update `qwen_ui_server/constants.py`**

Add `MAX_BROWSER_WS_CLIENTS = 4`, `MAX_WS_FRAME_BYTES = 16 * 1024 * 1024`, `WS_TICKET_TTL_SECONDS = 30.0` at `constants.py:45-50`, and insert `"qwen_client/browser_proxy.py"` in `CLIENT_WATCH_FILES` (`constants.py:72`).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_ui_server.py::test_browser_ws_constants_and_watch_files -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/constants.py tests/test_ui_server.py
git commit -m "feat(ui-constants): add browser WS limits and browser_proxy.py watch entry"
```

---

### Task C2: RPC Telemetry & Takeover State in `RpcEventReducer` (`qwen_ui_server/rpc_reducer.py`)

**Files:**
- Modify: `qwen_ui_server/rpc_reducer.py:100-124,207-222,450-470,664-721,797-891`
- Test: `tests/test_ui_server.py`

**Interfaces:**
- Consumes: `redact_url_credentials` / `_redact_text_unlocked`
- Produces: `_on_browser_takeover_changed`, `session["active_tool"]` (`{"name": str, "target": str} | None`) in `tool_start`/`tool_result`/`status`/`cancelled`/`error`/`ready`, `waiting_takeover` phase cleanup in `_on_error`.

- [ ] **Step 1: Write the failing test**

Add to `tests/test_ui_server.py`:
```python
def test_rpc_reducer_tracks_active_tool_and_browser_takeover_without_leaking_typed_text(isolated_controller):
    ctrl = isolated_controller
    with ctrl._lock:
        ctrl._session_gen = 1
        ctrl._session["status"] = "running"

    ctrl._handle_rpc_event(1, {"event": "browser_takeover_changed", "enabled": True})
    assert ctrl.get_state()["session"]["browser_takeover"] is True

    ctrl._handle_rpc_event(1, {"event": "status", "state": "waiting_takeover"})
    assert ctrl.get_state()["session"]["phase"] == "waiting_takeover"

    ctrl._handle_rpc_event(
        1,
        {
            "event": "tool_start",
            "id": "t1",
            "name": "browser_navigate",
            "arguments": {"url": "https://user:supersecret@app.test/login"},
            "auto_approved": True,
        },
    )
    active = ctrl.get_state()["session"]["active_tool"]
    assert active["name"] == "browser_navigate"
    assert "supersecret" not in active["target"]
    assert "app.test/login" in active["target"]

    # browser_type must never copy typed secret text into active_tool.target
    ctrl._handle_rpc_event(
        1,
        {
            "event": "tool_start",
            "id": "t2",
            "name": "browser_type",
            "arguments": {"element": "Password field", "text": "MyP@ssw0rd!"},
            "auto_approved": False,
        },
    )
    active2 = ctrl.get_state()["session"]["active_tool"]
    assert active2["name"] == "browser_type"
    assert "MyP@ssw0rd!" not in active2["target"]
    assert "Password field" in active2["target"]

    ctrl._handle_rpc_event(1, {"event": "tool_result", "id": "t2", "name": "browser_type", "approved": True, "output": "ok"})
    assert ctrl.get_state()["session"]["active_tool"] is None

    # Error during waiting_takeover resets phase to idle
    ctrl._handle_rpc_event(1, {"event": "status", "state": "waiting_takeover"})
    ctrl._handle_rpc_event(1, {"event": "error", "message": "boom"})
    assert ctrl.get_state()["session"]["phase"] == "idle"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_ui_server.py::test_rpc_reducer_tracks_active_tool_and_browser_takeover_without_leaking_typed_text -v`
Expected: FAIL (`KeyError: 'browser_takeover'` or `active_tool`)

- [ ] **Step 3: Implement `RpcEventReducer` handlers and telemetry in `qwen_ui_server/rpc_reducer.py`**

1. Register `"browser_takeover_changed": self._on_browser_takeover_changed` in `_handlers` (`rpc_reducer.py:102-123`).
2. Add `_on_browser_takeover_changed(self, _gen: int, ev: dict) -> None`: sets `ctrl._session["browser_takeover"] = bool(ev.get("enabled"))`, increments `_state_seq`, emits `session_status`.
3. Add helper `_summarize_active_tool(self, name: str, args: dict | None) -> dict | None`:
   - If `name` is empty, return `None`.
   - Extract safe concise target (`url` redacted with `redact_url_credentials` + `_redact_text_unlocked` for `browser_navigate`/`browser_tabs`; `element` or `ref` for `browser_click`/`browser_type` — never `text`; truncated to 120 chars).
4. Set `ctrl._session["active_tool"]` in `_on_tool_start`, clear `ctrl._session["active_tool"] = None` in `_on_ready`, `_on_status` (when `new_phase == "idle"`), `_on_tool_result`, `_on_cancelled`, `_on_error`.
5. Include `"waiting_takeover"` in `_on_error` active-phase reset check (`rpc_reducer.py:857-862`).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_ui_server.py::test_rpc_reducer_tracks_active_tool_and_browser_takeover_without_leaking_typed_text -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/rpc_reducer.py tests/test_ui_server.py
git commit -m "feat(rpc_reducer): expose browser_takeover and redacted active_tool telemetry"
```

---

### Task C3: Controller WS Ticket, Takeover Command & Socket Lifecycle (`qwen_ui_server/controller.py`)

**Files:**
- Modify: `qwen_ui_server/controller.py:135,307-320,377-386,419-458,1318-1346,1571-1603`
- Test: `tests/test_ui_server.py`

**Interfaces:**
- Consumes: `VncSocketDir`, `MAX_BROWSER_WS_CLIENTS`, `WS_TICKET_TTL_SECONDS`
- Produces:
  - `AppController.issue_ws_ticket(*, ttl_seconds: float = WS_TICKET_TTL_SECONDS) -> tuple[int, dict]`
  - `AppController.consume_ws_ticket(ticket: str) -> tuple[bool, int | None]`
  - `AppController.get_vnc_target(expected_gen: int) -> str | None`
  - `AppController.register_ws_connection(expected_gen: int, sock: socket.socket, *, max_clients: int = MAX_BROWSER_WS_CLIENTS) -> bool`
  - `AppController.unregister_ws_connection(sock: socket.socket) -> None`
  - `AppController.is_ws_session_active(expected_gen: int) -> bool`
  - `AppController.close_all_ws_connections_unlocked() -> None`
  - `AppController.set_browser_takeover(enabled: bool) -> tuple[int, dict]`
  - Updated `build_client_container_cmd(..., vnc_socket_dir=None, blocked_ui_port=None)`

- [ ] **Step 1: Write the failing test**

Add to `tests/test_ui_server.py`:
```python
def test_controller_ws_tickets_socket_tracking_and_set_browser_takeover(isolated_controller, tmp_path):
    import socket
    from qwen_ui_server.docker_ops import VncSocketDir

    ctrl = isolated_controller
    st_stopped, _ = ctrl.issue_ws_ticket()
    assert st_stopped == 409

    fake_vnc = VncSocketDir(parent_dir=str(tmp_path), vnc_dir=str(tmp_path), socket_path=str(tmp_path / "vnc.sock"))
    sent_cmds = []
    ctrl._send_rpc_cmd = lambda payload, **_kw: (sent_cmds.append(payload) or True, None)

    with ctrl._lock:
        ctrl._session_gen = 5
        ctrl._session["status"] = "running"
        ctrl._session["phase"] = "waiting_takeover"
        ctrl._session["browser_enabled"] = True
        ctrl._vnc_socket_dir = fake_vnc

    st_ok, body = ctrl.issue_ws_ticket(ttl_seconds=30.0)
    assert st_ok == 200 and body["ttl_seconds"] == 30
    ticket = body["ticket"]

    ok1, gen1 = ctrl.consume_ws_ticket(ticket)
    assert ok1 is True and gen1 == 5
    # Single-use: second consume fails
    assert ctrl.consume_ws_ticket(ticket) == (False, None)

    a, b = socket.socketpair()
    assert ctrl.register_ws_connection(5, a, max_clients=1) is True
    assert ctrl.register_ws_connection(5, b, max_clients=1) is False  # cap enforced

    # Seccomp / disabled live browser returns 409 when toggling takeover
    with ctrl._lock:
        ctrl._session["browser_enabled"] = False
    st_disabled, err_disabled = ctrl.set_browser_takeover(True)
    assert st_disabled == 409
    assert err_disabled.get("error")

    with ctrl._lock:
        ctrl._session["browser_enabled"] = True
    st_tk, tk_body = ctrl.set_browser_takeover(True)
    assert st_tk == 200
    assert sent_cmds[-1] == {"cmd": "set_browser_takeover", "enabled": True}
    assert tk_body["session"]["browser_takeover"] is True

    # cancel_turn works during waiting_takeover
    st_can, _ = ctrl.cancel_turn()
    assert st_can == 200

    with ctrl._lock:
        ctrl.close_all_ws_connections_unlocked()
    assert ctrl.is_ws_session_active(5) is True  # session_gen still 5 until bumped
    b.close()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_ui_server.py::test_controller_ws_tickets_socket_tracking_and_set_browser_takeover -v`
Expected: FAIL with `AttributeError: 'AppController' object has no attribute 'issue_ws_ticket'`

- [ ] **Step 3: Implement WS ticket, socket registry, and `set_browser_takeover` in `qwen_ui_server/controller.py`**

1. Initialize `"browser_enabled": False`, `"browser_takeover": False`, `"active_tool": None` in `self._session` (`controller.py:307-320`).
2. Initialize `self._vnc_socket_dir = None`, `self._ws_tickets: dict[str, tuple[float, int]] = {}`, `self._active_ws_sockets: set[socket.socket] = set()` in `__init__`.
3. Implement `issue_ws_ticket`, `consume_ws_ticket`, `get_vnc_target`, `register_ws_connection`, `unregister_ws_connection`, `is_ws_session_active`, `close_all_ws_connections_unlocked` (**caller MUST hold `self._lock`**, closing each registered socket via `shutdown(SHUT_RDWR)` + `close()` inside `try/except OSError` and clearing `_ws_tickets` + `_ws_connections` atomically).
4. Implement `set_browser_takeover(self, enabled: bool) -> tuple[int, dict]` mirroring `set_bypass_permissions` (validating `isinstance(enabled, bool)` -> `400`, requiring `status == "running"` AND `bool(self._session.get("browser_enabled"))` -> `409` otherwise so `--security seccomp` sessions reject takeover cleanly, sending `{"cmd": "set_browser_takeover", "enabled": enabled}` via `_send_rpc_cmd`, updating `_session["browser_takeover"]` and emitting `session_status`, without writing to `ui_state.json`).
5. Add `"waiting_takeover"` to `cancel_turn` cancellable phases (`controller.py:1576-1581`) and forward `vnc_socket_dir=None, blocked_ui_port=None` in `AppController.build_client_container_cmd`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_ui_server.py::test_controller_ws_tickets_socket_tracking_and_set_browser_takeover -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/controller.py tests/test_ui_server.py
git commit -m "feat(controller): add WS tickets, WS socket tracking, and set_browser_takeover"
```

---

### Task C4: Wire VNC UDS Dir & Teardown into `SessionSupervisor` (`qwen_ui_server/session_supervisor.py`)

**Files:**
- Modify: `qwen_ui_server/session_supervisor.py:33-46,140-250,758-908,1060-1080`
- Test: `tests/test_ui_server.py`

**Interfaces:**
- Consumes: `VncSocketDir`, `create_vnc_socket_dir`, `build_client_container_cmd(..., vnc_socket_dir=..., blocked_ui_port=...)` from `qwen_ui_server/docker_ops.py` (Task A2), `AppController.close_all_ws_connections_unlocked` (Task C3).
- Produces: Active `browser_enabled` session flag (`True` when `eff_sec != "seccomp"`, `False` when `seccomp`), automatic `vnc_socket_dir` creation & cleanup, immediate WS teardown on `stop_session` / `shutdown`.

- [ ] **Step 1: Write the failing test**

Add to `tests/test_ui_server.py`:
```python
def test_session_supervisor_creates_vnc_dir_for_auto_skips_for_seccomp_and_cleans_up(isolated_controller, tmp_path, monkeypatch):
    import types
    from qwen_ui_server import session_supervisor as ss
    from qwen_ui_server.docker_ops import SessionResources

    ctrl = isolated_controller
    seen_cmds = []
    created_dirs = []

    def fake_create_vnc_dir(*, rootless=False):
        from qwen_ui_server.docker_ops import VncSocketDir
        d = tmp_path / f"vnc-{len(created_dirs)}"
        d.mkdir()
        vd = VncSocketDir(parent_dir=str(d), vnc_dir=str(d), socket_path=str(d / "vnc.sock"))
        created_dirs.append(vd)
        return vd

    from qwen_ui_server.constants import CLIENT_IMAGE_NAME, SHELL_IMAGE_NAME

    monkeypatch.setattr(
        ctrl,
        "_probe_docker",
        lambda: {
            "ok": True,
            "image_exists": True,
            "client_image": CLIENT_IMAGE_NAME,
            "shell_image": SHELL_IMAGE_NAME,
            "apparmor_loaded": False,
            "apparmor_enabled": False,
            "selinux": False,
            "rootless": False,
        },
    )
    monkeypatch.setattr(ss, "create_vnc_socket_dir", fake_create_vnc_dir)
    monkeypatch.setattr("qwen_ui_server.controller.ensure_scope_file", lambda *_a, **_kw: False)
    monkeypatch.setattr("qwen_ui_server.controller.cleanup_session_resources", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "qwen_ui_server.controller.subprocess.run",
        lambda cmd, **_kw: types.SimpleNamespace(returncode=0, stdout="ipc-v\n" if cmd[:3] == ["docker", "volume", "create"] else "sh-cid\n", stderr=""),
    )

    class _FakeProc:
        def __init__(self, cmd, **_kw):
            seen_cmds.append(cmd)
            self.stdin = types.SimpleNamespace(closed=False, write=lambda _s: None, flush=lambda: None, close=lambda: None)
            self.stdout = iter(['{"event":"ready","tools":["bash"]}\n'])
            self.stderr = iter([])
        def wait(self, timeout=None): return 0
        def poll(self): return 0

    monkeypatch.setattr("qwen_ui_server.controller.subprocess.Popen", _FakeProc)

    with ctrl._lock:
        ctrl._health["docker"].update({"ok": True, "image_exists": True, "client_image": CLIENT_IMAGE_NAME, "shell_image": SHELL_IMAGE_NAME})
        ctrl._session["flags"]["security"] = "auto"
        ctrl._session_gen = 30
        ctrl._session["status"] = "starting"
    ctrl._run_session_thread(30, SessionResources(30))
    assert any("QWEN_VNC_SOCKET=/vnc/vnc.sock" in c for c in seen_cmds[0])
    assert len(created_dirs) == 1
    assert not Path(created_dirs[0].parent_dir).exists()

    seen_cmds.clear()
    with ctrl._lock:
        ctrl._session["flags"]["security"] = "seccomp"
        ctrl._session_gen = 31
        ctrl._session["status"] = "starting"
    ctrl._run_session_thread(31, SessionResources(31))
    assert all("QWEN_VNC_SOCKET=/vnc/vnc.sock" not in c for c in seen_cmds[0])
    assert len(created_dirs) == 1  # skipped in seccomp
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_ui_server.py::test_session_supervisor_creates_vnc_dir_for_auto_skips_for_seccomp_and_cleans_up -v`
Expected: FAIL (`AttributeError: module 'qwen_ui_server.session_supervisor' has no attribute 'create_vnc_socket_dir'`)

- [ ] **Step 3: Update `qwen_ui_server/session_supervisor.py`**

1. Import `VncSocketDir`, `create_vnc_socket_dir` from `.docker_ops` (`session_supervisor.py:33-45`).
2. Update `SessionSupervisor.build_client_container_cmd` (`session_supervisor.py:140-193`) to accept & forward `vnc_socket_dir` and `blocked_ui_port`.
3. In `stop_session_under_lifecycle_lock` (`session_supervisor.py:199-249`): while holding `ctrl._lock` (inside the lock-protected state teardown block), set `ctrl._vnc_socket_dir = None`, call `ctrl.close_all_ws_connections_unlocked()`, and reset `browser_enabled = False`, `browser_takeover = False`, `active_tool = None` when `reset_status=True` (and `browser_takeover = False`, `active_tool = None` always).
4. In `run_session_thread` (`session_supervisor.py:758-908` & `1032-1080`):
   - Compute `eff_sec` before `build_client_container_cmd`; if `eff_sec != "seccomp"`, call `vnc_dir = create_vnc_socket_dir(rootless=bool(docker_probe.get("rootless", False)))`, register `res.vnc_socket_dir = vnc_dir` (respecting `res.aborted`), pass `vnc_socket_dir=vnc_dir.vnc_dir` and `blocked_ui_port=ctrl.port if client_network == "host" else None` in both `build_client_container_cmd` branches, and set `ctrl._vnc_socket_dir = vnc_dir`, `ctrl._session["browser_enabled"] = True`, `ctrl._session["browser_takeover"] = False`.
   - When `eff_sec == "seccomp"`, set `ctrl._vnc_socket_dir = None`, `ctrl._session["browser_enabled"] = False`, `ctrl._session["browser_takeover"] = False`.
   - On natural exit / `finally:`, clear `ctrl._vnc_socket_dir`, reset `browser_enabled`/`browser_takeover`/`active_tool`, close WS connections, and let `res.cleanup_once` remove `vnc_dir`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_ui_server.py -k "vnc_dir or session_supervisor or cleanup" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/session_supervisor.py tests/test_ui_server.py
git commit -m "feat(supervisor): wire host VNC UDS lifecycle and seccomp fallback"
```

---

### Task C5: WebSocket Ticket/Takeover Endpoints & RFC 6455 UDS Proxy (`qwen_ui_server/http_server.py`)

**Files:**
- Modify: `qwen_ui_server/http_server.py:31-42,403-536,682-857`
- Test: `tests/test_ui_server.py`

**Interfaces:**
- Consumes: `AppController.issue_ws_ticket`, `consume_ws_ticket`, `get_vnc_target`, `register_ws_connection`, `unregister_ws_connection`, `is_ws_session_active`, `set_browser_takeover`, `MAX_BROWSER_WS_CLIENTS`, `MAX_WS_FRAME_BYTES`, `SECURITY_HEADERS`
- Produces:
  - `POST /api/browser/ws-ticket`
  - `POST /api/browser/takeover`
  - `GET /api/browser/ws?ticket=...` (RFC 6455 handshake + UDS <-> WS bidirectional binary pump)

- [ ] **Step 1: Write the failing test**

Add to `tests/test_ui_server.py` (covering **Review Focus #1**: buffered pipelined tail drain vs empty socket non-blocking handshake, plus Origin/Sec-Fetch-Site/ticket/unmasked rejection/clean shutdown):
```python
def test_http_server_browser_ws_proxy_ticket_origin_drain_and_teardown(isolated_controller, tmp_path):
    import base64, hashlib, os, socket, struct, threading, httpx
    from qwen_ui_server.http_server import create_http_server
    from qwen_ui_server.docker_ops import VncSocketDir

    ctrl = isolated_controller
    httpd = create_http_server(ctrl, 0)
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    vnc_sock_path = str(tmp_path / "vnc.sock")
    uds_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    uds_srv.bind(vnc_sock_path)
    uds_srv.listen(4)
    uds_seen = []

    def accept_uds():
        while True:
            try:
                conn, _ = uds_srv.accept()
            except OSError:
                return
            conn.sendall(b"RFB 003.008\n")
            data = conn.recv(1024)
            uds_seen.append(data)
            conn.sendall(b"\x01\x01")
            conn.close()

    uds_th = threading.Thread(target=accept_uds, daemon=True)
    uds_th.start()

    try:
        with ctrl._lock:
            ctrl._session_gen = 7
            ctrl._session["status"] = "running"
            ctrl._session["browser_enabled"] = True
            ctrl._vnc_socket_dir = VncSocketDir(parent_dir=str(tmp_path), vnc_dir=str(tmp_path), socket_path=vnc_sock_path)

        base = f"http://127.0.0.1:{port}"
        with httpx.Client(trust_env=False, timeout=3.0) as client:
            t_resp = client.post(
                f"{base}/api/browser/ws-ticket",
                headers={"X-Qwen-Token": ctrl.token, "Origin": base},
                json={},
            )
            assert t_resp.status_code == 200
            ticket = t_resp.json()["ticket"]
            assert ticket

            # Cross-origin WS upgrade rejected with 403 and does not consume ticket when Origin fails first
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            s_bad = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            s_bad.sendall(
                f"GET /api/browser/ws?ticket={ticket} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws_key}\r\n\r\n".encode()
            )
            assert b"403" in s_bad.recv(4096)
            s_bad.close()

        # Valid WS upgrade WITH pipelined client masked binary frame right after headers (BufferedReader drain test!)
        def make_masked_bin(payload: bytes) -> bytes:
            mask = b"\x11\x22\x33\x44"
            hdr = bytes([0x82, 0x80 | len(payload)]) + mask
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            return hdr + masked

        # Browser WebSocket upgrade in cookielessMode sends neither Cookie nor X-Qwen-Token
        upgrade_req = (
            f"GET /api/browser/ws?ticket={ticket} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nOrigin: {base}\r\nSec-Fetch-Site: same-origin\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n\r\n"
        ).encode()
        assert b"Cookie:" not in upgrade_req
        assert b"X-Qwen-Token:" not in upgrade_req
        s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        pipelined_frame = make_masked_bin(b"RFB 003.008\n")
        s.sendall(upgrade_req + pipelined_frame)
        raw = b""
        while b"\r\n\r\n" not in raw:
            raw += s.recv(4096)
        hdr_part, rest = raw.split(b"\r\n\r\n", 1)
        assert b"101 Switching Protocols" in hdr_part
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        assert expected_accept.encode() in hdr_part

        # Read server binary frame containing "RFB 003.008\n"
        while len(rest) < 14:
            rest += s.recv(4096)
        assert rest[0] == 0x82 and rest[1] == 12
        assert rest[2:14] == b"RFB 003.008\n"
        # Verify pipelined client frame reached UDS server!
        assert b"RFB 003.008\n" in b"".join(uds_seen)
        s.close()
    finally:
        uds_srv.close()
        ctrl.shutdown()
        httpd.shutdown()
        httpd.server_close()
        srv_thread.join(timeout=2.0)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_ui_server.py::test_http_server_browser_ws_proxy_ticket_origin_drain_and_teardown -v`
Expected: FAIL (`assert 404 == 200` on `/api/browser/ws-ticket`)

- [ ] **Step 3: Implement `/api/browser/ws-ticket`, `/api/browser/takeover`, and RFC 6455 `/api/browser/ws` in `qwen_ui_server/http_server.py`**

1. In `_handle_post` (`http_server.py:682-857`):
   - `POST /api/browser/ws-ticket`: call `self.controller.issue_ws_ticket()`, return JSON.
   - `POST /api/browser/takeover`: call `self.controller.set_browser_takeover(body.get("enabled"))`, return JSON.
2. In `_handle_get` (`http_server.py:483-534`):
   - Place `if path == "/api/browser/ws": return self._handle_browser_ws(params)` **BEFORE** `if path.startswith("/api/"):` and `_is_api_get_authorized()` (`http_server.py:483-487`), because `new WebSocket()` in `cookielessMode` cannot set `Cookie` or `X-Qwen-Token` headers and instead authenticates via strict `Origin`/`Sec-Fetch-Site` + single-use `?ticket=` inside `_handle_browser_ws(params)` (and reject `HEAD /api/browser/ws` with `405 Allow: GET` in `do_HEAD`).
3. Implement `self._handle_browser_ws(params)`:
   - Enforce `_is_same_origin_post(require_origin=True)` and single `Sec-Fetch-Site` in `("same-origin", "none")` (`403` JSON on failure).
   - Validate single `Upgrade: websocket`, `Connection` contains `upgrade`, `Sec-WebSocket-Version: 13`, and 16-byte base64 `Sec-WebSocket-Key` (`400` JSON on malformed upgrade).
   - Consume `ticket = (params.get("ticket") or [""])[0]` via `self.controller.consume_ws_ticket(ticket)` (`403` JSON if invalid/expired).
   - Wait up to `2.0` s (`0.05` s intervals) for `self.controller.get_vnc_target(expected_gen)` and `os.path.exists(sock_path)` while `not _shutdown_event.is_set()`; connect `socket.AF_UNIX` `uds_sock` (`409`/`503` JSON on unavailability).
   - Call `self.controller.register_ws_connection(expected_gen, self.connection, max_clients=...)` (`503` JSON if limit hit).
   - Send `101 Switching Protocols` + `Sec-WebSocket-Accept` + `Cache-Control: no-store` + `SECURITY_HEADERS`; set `self.close_connection = True`, `TCP_NODELAY = 1`.
   - **Drain buffered `rfile` without blocking (Python 3.14 `BufferedReader.read1` returns `b""` rather than raising `BlockingIOError` on non-blocking EOF/empty, so loop cleanly until empty or `BlockingIOError`):**
     ```python
     client_buf = bytearray()
     self.connection.settimeout(0.0)
     try:
         while True:
             chunk = self.rfile.read1(65536)
             if not chunk:
                 break
             client_buf.extend(chunk)
     except BlockingIOError:
         pass
     self.connection.settimeout(None)
     ```
   - Pump RFC 6455 frames via `select.select([conn, uds_sock], [], [conn, uds_sock], 0.25)` checking `_shutdown_event.is_set()` and `is_ws_session_active(expected_gen)`: parse masked frames (reject unmasked/`RSV!=0` with `1002`, text `0x01` with `1003`, >`MAX_WS_FRAME_BYTES` with `1009`, echo `Close`, answer `Ping` with `Pong`, forward `Binary`+continuation to `uds_sock`), frame `uds_sock.recv(65536)` as unmasked `0x82` binary frames, send `0x89\x00` Ping every `20.0` s idle, and close `uds_sock` + `unregister_ws_connection(conn)` in `finally:`.

- [ ] **Step 4: Run tests to verify pass**

Run: `pytest tests/test_ui_server.py -k "browser_ws or SECURITY_HEADERS or shutdown" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add qwen_ui_server/http_server.py tests/test_ui_server.py
git commit -m "feat(http): add /api/browser/ws-ticket, /api/browser/takeover, and RFC 6455 UDS proxy"
```

---

### Task C6: Pure Zero-Dependency ES-Module RFB 3.8 Client (`web/modules/vnc_client.js`)

**Files:**
- Create: `web/modules/vnc_client.js`
- Test: `tests/test_web_unit.mjs`

**Interfaces:**
- Consumes: Browser/Node `WebSocket`, `DecompressionStream("deflate")`, `CanvasRenderingContext2D`
- Produces: `export class VncClient` with:
  - `connect(wsUrl: string)` / `disconnect()`
  - `setPaused(paused: boolean)`
  - `sendPointer(x: number, y: number, buttonMask: number)`
  - `sendKey(keysym: number, down: boolean)` / `domEventToKeysym(ev: KeyboardEvent): number | null` (exported helper)
  - `sendClientCutText(text: string): { sent: boolean, nonLatin1: boolean }`
  - `requestDesktopSize(width: number, height: number)`

- [ ] **Step 1: Write the failing test**

Add to `tests/test_web_unit.mjs`:
```javascript
import { deflateSync } from "node:zlib";
import { VncClient, domEventToKeysym } from "../web/modules/vnc_client.js";

describe("VncClient RFB 3.8 protocol", () => {
  it("completes handshake, decodes Raw/CopyRect/Zlib/ExtendedDesktopSize, and maps keysyms", async () => {
    const sent = [];
    let fakeWs = null;
    const putCalls = [];
    const drawCalls = [];
    const canvas = {
      width: 100,
      height: 100,
      getContext() {
        return {
          createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
          putImageData: (img, x, y) => putCalls.push({ x, y, w: img.width, h: img.height, px0: Array.from(img.data.slice(0, 4)) }),
          drawImage: (_c, sx, sy, sw, sh, dx, dy) => drawCalls.push({ sx, sy, sw, sh, dx, dy }),
        };
      },
    };
    const resizes = [];
    const client = new VncClient({
      canvas,
      createWebSocket: (url) => {
        fakeWs = {
          url,
          binaryType: "blob",
          readyState: 1,
          send: (buf) => sent.push(new Uint8Array(buf)),
          close: () => { fakeWs.readyState = 3; },
        };
        setTimeout(() => fakeWs.onopen?.(), 0);
        return fakeWs;
      },
      onResize: (w, h) => resizes.push([w, h]),
    });

    client.connect("ws://127.0.0.1:8765/api/browser/ws?ticket=t1");
    await new Promise((r) => setTimeout(r, 5));

    // Handshake: RFB 003.008\n -> SecurityTypes [1] -> SecurityResult 0 -> ServerInit 2x2
    fakeWs.onmessage({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
    fakeWs.onmessage({ data: Uint8Array.from([1, 1]).buffer });
    fakeWs.onmessage({ data: Uint8Array.from([0, 0, 0, 0]).buffer });
    const initBuf = new Uint8Array(24 + 4);
    const iv = new DataView(initBuf.buffer);
    iv.setUint16(0, 2, false);
    iv.setUint16(2, 2, false);
    iv.setUint32(20, 4, false);
    initBuf.set(new TextEncoder().encode("Test"), 24);
    fakeWs.onmessage({ data: initBuf.buffer });
    assert.deepEqual(resizes, [[2, 2]]);

    // Zlib rect (1x1 at 0,0) with RGB [10, 20, 30, 0]
    const zPayload = deflateSync(Uint8Array.from([10, 20, 30, 0]));
    const fbuf = new Uint8Array(4 + 12 + 4 + zPayload.length);
    const fv = new DataView(fbuf.buffer);
    fv.setUint8(0, 0);
    fv.setUint16(2, 1, false); // numRects = 1
    fv.setUint16(4, 0, false); fv.setUint16(6, 0, false);
    fv.setUint16(8, 1, false); fv.setUint16(10, 1, false);
    fv.setInt32(12, 6, false); // Zlib
    fv.setUint32(16, zPayload.length, false);
    fbuf.set(zPayload, 20);
    fakeWs.onmessage({ data: fbuf.buffer });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(putCalls.length, 1);
    assert.deepEqual(putCalls[0].px0, [10, 20, 30, 255]);

    // Keysym checks: Cyrillic Unicode + Ctrl+Russian fallback + Escape
    assert.equal(domEventToKeysym({ key: "Escape", code: "Escape" }), 0xff1b);
    assert.equal(domEventToKeysym({ key: "я", code: "KeyZ", ctrlKey: false }), 0x0100044f);
    assert.equal(domEventToKeysym({ key: "с", code: "KeyC", ctrlKey: true }), 0x0063);
    // Zlib RFB streams use Z_SYNC_FLUSH without Z_FINISH; disconnect() after a Zlib frame must abort/cancel cleanly (never throw Z_BUF_ERROR)
    await assert.doesNotReject(async () => {
      await client.disconnect();
    });
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test tests/test_web_unit.mjs`
Expected: FAIL (`Cannot find module '../web/modules/vnc_client.js'`)

- [ ] **Step 3: Implement `web/modules/vnc_client.js`**

Implement `VncClient` and `domEventToKeysym` per spec §5.1:
- Exact RFB `003.008` handshake (`None (1)`, `ClientInit(shared=1)`, `ServerInit`), `SetPixelFormat` (32-bpp RGBX `redShift=0, greenShift=8, blueShift=16`), `SetEncodings` (`1, 6, 0, -223, -308`).
- Streaming byte reader queue (handling arbitrary WebSocket frame fragmentation) + persistent `DecompressionStream("deflate")` reader/writer with residue buffer for Zlib `6`. On `disconnect()` (and WS close/error cleanup), tear down the persistent `DecompressionStream` exclusively via `writer.abort().catch(() => {})` + `reader.cancel().catch(() => {})` (never `writer.close()`, which rejects with `TypeError: Z_BUF_ERROR: unexpected end of file` on `Z_SYNC_FLUSH` streams lacking `Z_FINISH`), making `disconnect()` return a clean settled promise.
- `Raw (0)`, `CopyRect (1)`, `Zlib (6)`, `DesktopSize (-223)`, `ExtendedDesktopSize (-308)` (tracking `lastScreenId` & `lastScreenFlags` for `SetDesktopSize (251)`), `ServerCutText (3)`, `Bell (2)`, `SetColourMapEntries (1)`.
- `setPaused(paused)` gating `FramebufferUpdateRequest` (full `incremental=0` on resume).
- `sendPointer`, `sendKey`, `sendClientCutText`, `requestDesktopSize`, `domEventToKeysym`.

- [ ] **Step 4: Run JS syntax and unit tests**

Run: `node --check web/modules/vnc_client.js && node --test tests/test_web_unit.mjs`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add web/modules/vnc_client.js tests/test_web_unit.mjs
git commit -m "feat(web): implement zero-dependency ES-module RFB 3.8 canvas client"
```

---

### Task C7: Workbench State, DOM, HTML, CSS & `modals.js` Inertness (`web/`)

**Files:**
- Modify: `web/index.html:40-77,458-475,680-683`
- Modify: `web/styles/workbench.css:223-233,2425-2489`
- Modify: `web/modules/dom.js:5-184`
- Modify: `web/modules/constants.js:105-135`
- Modify: `web/modules/state.js:12-172,198-258`
- Modify: `web/modules/views.js:35-72,705-771`
- Modify: `web/modules/modals.js:82-100`
- Test: `tests/test_frontend_contract.py`, `tests/test_web_unit.mjs`

**Interfaces:**
- Consumes: `store` (`state.js`), `els` (`dom.js`), `DEFAULT_STATE` (`constants.js`)
- Produces: DOM IDs (`toggleBrowserBtn`, `browserSplitter`, `browserPane`, `browserToolbar`, `browserConnBadge`, `browserLlmBadge`, `browserTakeoverBtn`, `browserPrivacyBtn`, `browserScaleBtn`, `browserPasteBtn`, `browserPastePopover`, `browserPasteInput`, `browserPasteSendBtn`, `browserReleaseFocusBtn`, `browserFullscreenBtn`, `browserCloseBtn`, `browserViewportWrap`, `browserCanvas`, `browserPrivacyOverlay`, `browserPrivacyShowBtn`, `browserOfflineOverlay`, `browserOfflineText`, `mobileViewSwitcher`, `mobileTabChat`, `mobileTabBrowser`, `phaseReturnBrowserBtn`), normalized `session.{browser_enabled,browser_takeover,active_tool}`, and `browserPane.inert` sync in `modals.js`.

- [ ] **Step 1: Write the failing tests**

1. Add to `tests/test_frontend_contract.py`:
   - Assert `#toggle-browser-btn`, `#browser-pane`, `#browser-canvas`, `#browser-takeover-btn`, `#browser-privacy-btn`, `#browser-paste-btn`, `#browser-splitter` exist in `web/index.html` and `#browser-pane` starts `hidden`.
2. Add to `tests/test_web_unit.mjs`:
   - Test `syncBackgroundInertness()` sets `els.browserPane.inert = true` when mobile sidebar is open (and `false` when modal is open or sidebar closed).
   - Test `normalizeSession()` preserves `browser_enabled`, `browser_takeover`, and `active_tool`.
   - Test `renderPhaseBanner()` shows `"Пауза: браузер у пользователя"`, shows `#phase-return-browser-btn`, applies `.phase-waiting` in both `renderHeader()` (`views.js:67`) and `renderPhaseBanner()` (`views.js:727`), keeps `els.cancelTurnBtn.hidden === false` during `phase === "waiting_takeover"`, and hides `els.phaseReturnBrowserBtn.hidden = true` inside the `!active` early return (`views.js:712-719`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_frontend_contract.py -v && node --test tests/test_web_unit.mjs`
Expected: FAIL (missing `#browser-pane` in `web/index.html`, failing `inert`/`waiting_takeover` assertions)

- [ ] **Step 3: Update HTML, CSS, `dom.js`, `constants.js`, `state.js`, `views.js`, and `modals.js`**

1. `web/index.html`: add `#toggle-browser-btn` in `#topbar`, `#mobile-view-switcher` for `<=960px`, `#browser-splitter` (`hidden`), `#browser-pane` (`hidden`) with toolbar + `#browser-paste-popover` (`hidden`) + `#browser-canvas` (`tabindex="0"`) + `#browser-privacy-overlay` (`hidden`) + `#browser-offline-overlay`, and `#phase-return-browser-btn` in `#phase-banner` (`hidden`). Keep zero inline `style=`/`on*=`, zero duplicate IDs, and Russian labels.
2. `web/styles/workbench.css`: add `.workspace-grid.has-browser-pane` 4-column grid (`356px minmax(340px, 1fr) 6px var(--browser-pane-width, clamp(380px, 44vw, 760px))`), `.browser-pane`, `.browser-splitter`, `.browser-toolbar`, `.browser-viewport-wrap`, `.browser-canvas` (`width: auto; height: auto; max-width: 100%; max-height: 100%` in Fit mode vs scrollable `1:1`), `.browser-overlay`, `.browser-pane:fullscreen`, and `@media (max-width: 960px)` switcher rules (`main-pane` vs `browser-pane` toggle).
3. `web/modules/dom.js`: register all new IDs in `ELEMENT_ID_MAP`.
4. `web/modules/constants.js` & `web/modules/state.js`: add `browser_enabled: false`, `browser_takeover: false`, `active_tool: null` to `DEFAULT_STATE.session` & `normalizeSession`, and UI browser flags (`browserPaneOpen`, `browserConnStatus`, `browserPrivacyMask`, `browserScaleMode`, `browserMobileView`, `browserFbSize`) to `store` and `resetStateStoreForTest` (NEVER importing `dom.js` into `state.js`!).
5. `web/modules/views.js`: handle `ph === "waiting_takeover"` in `renderHeader()` (`views.js:67`, adding `"phase-waiting"` class alongside `"waiting_approval"`) & `renderPhaseBanner()` (`views.js:727`, adding `"phase-waiting"` class, showing `"Пауза: браузер у пользователя"`, toggling `#phase-return-browser-btn`, keeping `#cancel-turn-btn` enabled), AND explicitly set `els.phaseReturnBrowserBtn.hidden = true` inside the `!active` early return (`views.js:712-719`).
6. `web/modules/modals.js`: in `syncBackgroundInertness()`, also set `if (browserPane) browserPane.inert = !modalOpen && sidebarOpen;`.

- [ ] **Step 4: Run tests to verify Task C7 passes**

Run: `pytest tests/test_frontend_contract.py -v && node --test tests/test_web_unit.mjs`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add web/index.html web/styles/workbench.css web/modules/dom.js web/modules/constants.js web/modules/state.js web/modules/views.js web/modules/modals.js tests/test_frontend_contract.py tests/test_web_unit.mjs
git commit -m "feat(web): add browser-pane layout, state fields, waiting_takeover UI, and modal inertness"
```

---

### Task C8: Browser Pane Controller, Hotkey Exemption, Transport Lifecycle & `app.js` (`web/`)

**Files:**
- Create: `web/modules/browser_pane.js`
- Modify: `web/modules/utils.js:210-243`
- Modify: `web/modules/actions.js:573-654`
- Modify: `web/modules/transport.js:47-61,505-527,1314-1349`
- Modify: `web/app.js:1-114`
- Test: `tests/test_frontend_contract.py`, `tests/test_web_unit.mjs`

**Interfaces:**
- Consumes: `VncClient`, `domEventToKeysym` (`vnc_client.js`), `apiPost` (`transport.js`), `els` (`dom.js`), `store` (`state.js`), `showToast` (`utils.js`)
- Produces:
  - `isBrowserViewportTarget(el) -> boolean` in `web/modules/utils.js`
  - `initBrowserPane()`, `renderBrowserPane()`, `toggleBrowserPane(open?)`, `disconnectBrowserPane()`, `handleToggleTakeover()` in `web/modules/browser_pane.js`
  - Wired lifecycle in `web/app.js` and `web/modules/transport.js` (with `pagehide`/`pageshow`, never `beforeunload`).

- [ ] **Step 1: Write the failing test**

1. Add `"vnc_client.js"` and `"browser_pane.js"` to `EXPECTED_MODULES` in `tests/test_frontend_contract.py:17-30`.
2. Add to `tests/test_web_unit.mjs` (covering **Review Focus #5** + WS ticket connect + paste popover + `ResizeObserver` Fit mode):
```javascript
import { isBrowserViewportTarget } from "../web/modules/utils.js";

describe("Browser pane controls and hotkey safety", () => {
  it("exempts #browser-canvas from global approval Y/N/Escape shortcuts without breaking body/editable shortcuts", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "c1" }), { status: 200 });
      calls.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    store.state.pending_approval = { id: "apr-cv", name: "bash", arguments: "{}" };
    store.approvalAppearedAt = Date.now() - 1000;
    assert.equal(isBrowserViewportTarget(els.browserCanvas), true);
    assert.equal(isBrowserViewportTarget(domEnv.doc.body), false);

    for (const key of ["y", "n", "н", "т", "Escape"]) {
      handleGlobalKeydown({ key, target: els.browserCanvas, preventDefault() {} });
    }
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(calls.length, 0);
  });
});
```
Also add unit tests in `tests/test_web_unit.mjs` verifying `browser_pane.js`:
- Opens pane -> requests `POST /api/browser/ws-ticket`, constructs `ws://.../api/browser/ws?ticket=...`, shows offline overlay when `effective_security === "seccomp"` or `status === "stopped"` without opening WS.
- `handleToggleTakeover()` posts `POST /api/browser/takeover` (`{"enabled": true/false}`).
- Privacy mask toggles `#browser-privacy-overlay` and calls `vncClient.setPaused(true/false)`.
- `Ctrl+Shift+Escape` on `#browser-canvas` releases any held tracked modifiers (`sendKey(ks, false)`), calls `blur()`, and focuses `#composer-input`.
- Pressing tracked modifier keys (`Shift`, `Control`, `Alt`, `Meta`) on `#browser-canvas` then firing canvas `blur` or `disconnect()` emits `sendKey(ks, false)` key-up events so modifiers never get stuck inside `Xvnc`.
- When `hasOpenModal()` returns `true`, `keydown`/`keyup` on `#browser-canvas` do not capture or forward keys to VNC.

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test tests/test_web_unit.mjs`
Expected: FAIL (`SyntaxError` / missing `isBrowserViewportTarget` and `browser_pane.js`)

- [ ] **Step 3: Implement `utils.js`, `actions.js`, `transport.js`, `browser_pane.js`, and `app.js`**

1. `web/modules/utils.js`: export `isBrowserViewportTarget(el)` (`Boolean(el && typeof el === "object" && (el.id === "browser-canvas" || el.closest?.("#browser-canvas")))`).
2. `web/modules/actions.js`: in `handleGlobalKeydown(ev)` (`actions.js:573-654`), return early before approval `Escape` (around line 600) and before `y`/`n`/`н`/`т` (around line 639) whenever `isBrowserViewportTarget(ev.target)` is true (keep modal/sidebar `Escape` handling above line 600 untouched).
3. `web/modules/transport.js`: add `onAuthFailure: () => {}`, `onPageHide: () => {}`, `onPageShow: () => {}` hooks to `transportCallbacks`, invoking them in `handleAuthFailure`, `teardownSseOnPageHide`, and `pageshow` listener (`transport.js:1339-1348`). Never use `beforeunload`.
4. `web/modules/browser_pane.js`:
   - Manage `VncClient` instance, reconnect timer (exponential backoff when `store.browserPaneOpen && session.status === "running" && session.browser_enabled && !store.authFailed`), and `ResizeObserver` (250 ms debounce, clamped `640x480..1920x1200`, even dims) sending `requestDesktopSize` in Fit mode.
   - Import `hasOpenModal` from `./modals.js`, maintain a `pressedModifiers` set for modifier keysyms (`Shift`/`Control`/`Alt`/`Meta`), and define `releaseAllModifiers()` calling `sendKey(ks, false)` on each tracked modifier before clearing the set.
   - Bind canvas pointer (`mousedown`/`mousemove`/`mouseup`/`wheel`/`contextmenu` `preventDefault`), `blur` (calls `releaseAllModifiers()`), and keyboard (`keydown`/`keyup`: return immediately without `sendKey` while `hasOpenModal()` is true; `Ctrl+Shift+Escape` calls `releaseAllModifiers()`, blurs canvas & focuses `#composer-input`; all other keys update `pressedModifiers` + `preventDefault()` + `stopPropagation()` + `sendKey`). Also call `releaseAllModifiers()` inside `disconnect()` before closing the RFB client.
   - Bind `#browser-splitter` pointer drag + `ArrowLeft`/`ArrowRight` resize setting `--browser-pane-width` on `.workspace-grid` via `.style.setProperty(...)`.
   - Bind `#browser-takeover-btn` & `#phase-return-browser-btn` (`apiPost("/api/browser/takeover", { enabled })`), `#browser-privacy-btn` & `#browser-privacy-show-btn` (`setPaused`), `#browser-scale-btn`, `#browser-paste-btn` popover (`sendClientCutText` explicitly on button click, never silent clipboard read), `#browser-fullscreen-btn` + `fullscreenchange`, `#browser-close-btn`, and `#mobile-tab-chat` / `#mobile-tab-browser`.
5. `web/app.js`: import `browser_pane.js`, call `initBrowserPane()`, call `renderBrowserPane()` inside `onRenderAll`, `onRenderSessionAndBudget`, `onRenderHeader`, and wire `transportCallbacks` `onAuthFailure`/`onPageHide`/`onPageShow`.

- [ ] **Step 4: Run all frontend contract & unit tests**

Run: `pytest tests/test_frontend_contract.py -v && node --test tests/test_web_unit.mjs`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add web/modules/browser_pane.js web/modules/utils.js web/modules/actions.js web/modules/transport.js web/app.js tests/test_web_unit.mjs
git commit -m "feat(web): wire browser pane controls, WS ticket client, and canvas hotkey safety"
```

---

## Final Cross-Stream Verification

Run the full verification suite after all three streams land:

- [ ] **Full backend, security, frontend contract & JS unit test suite:**
  ```bash
  pytest -q
  npm run check
  npm test
  ```
  Expected: All pytest tests and Node syntax/unit tests pass with zero failures or skipped assertions on Node checks.

- [ ] **Optional Docker image & live `--check` verification (when Docker daemon is running):**
  ```bash
  docker build --target shell -t qwen-caido-shell:1 .
  docker build --target client -t qwen-caido-client:1 .
  bash run --check
  ```
  Expected: Both stages build cleanly, `bash run --check` exits `0`, and starting a Web UI session (`./qwen-ui --no-open`) serves `/api/browser/ws-ticket`, upgrades `/api/browser/ws`, and displays live Chromium inside `#browser-pane`.

---

## Self-Review

1. **Spec coverage check:**
   - §2.1 `Dockerfile` (`Xvnc`, `matchbox`, `/vnc`, `/etc/chromium/policies/managed/qwen.json`) -> Task A1.
   - §2.2 `start` (`Xvnc` UDS `0666`, `-AlwaysShared`, `-nolisten tcp`, `-SecurityTypes None`, sanitized env, silent stdout/stderr -> `/tmp/xvnc.log`) & §2.4 `run` -> Task A1.
   - §2.3 `docker_ops.py` (`VncSocketDir`, `0700` outer / ACL or `0777` inner, `SessionResources`, `seccomp` disablement, `QWEN_XAUTH` bypass when active) -> Task A2.
   - §3.1 `@playwright/mcp` (`--user-data-dir`, no `--isolated`, no `--headless`, `--proxy-server`, `--config` maximized, eager warm-up, `HOME` env, stale lock cleanup) -> Tasks B3, B5.
   - §3.2 `BrowserFilterProxy` (SSRF, obfuscated IPs, DNS rebinding IP pinning, loopback internal ports) & `raw_http_guard.py` (`SCOPE.md` on `browser_navigate` / `browser_tabs`) -> Tasks B1, B2.
   - §3.3 `set_browser_takeover`, `waiting_takeover`, bypass override, post-takeover tab sync, `active_tool` telemetry -> Tasks B4, B5, C2.
   - §4.1–4.3 `constants.py`, `controller.py`, `session_supervisor.py`, `http_server.py` (30s ticket, `Origin`/`Sec-Fetch-Site`, RFC 6455 codec, `rfile.read1` drain, immediate WS teardown) -> Tasks C1, C3, C4, C5.
   - §5.1–5.2 `vnc_client.js`, `browser_pane.js`, `index.html`, `workbench.css`, hotkeys, `modals.js` `inert`, `pagehide` -> Tasks C6, C7, C8.
2. **File-ownership collision check:** Zero shared modified/created files between Stream A, Stream B, and Stream C; zero edits to uncommitted `qwen_client/config.py`, `providers.py`, `rpc.py`, `tests/test_core_agent.py`, `PRODUCT.md`.
3. **Type & symbol consistency check:** `VncSocketDir`, `create_vnc_socket_dir`, `BrowserFilterProxy`, `build_playwright_args`, `write_playwright_config`, `prepare_ephemeral_profile`, `sync_tabs_after_takeover`, `_apply_set_browser_takeover`, `wait_for_takeover_release`, `_wait_if_browser_takeover`, `issue_ws_ticket`, `consume_ws_ticket`, `get_vnc_target`, `register_ws_connection`, `unregister_ws_connection`, `is_ws_session_active`, `close_all_ws_connections_unlocked`, `set_browser_takeover`, `VncClient`, `domEventToKeysym`, `isBrowserViewportTarget`, `EXPECTED_MODULES`, `CLIENT_WATCH_FILES` match verbatim across every `Consumes:`/`Produces:` block.
4. **Review Focus coverage:** All 5 failure modes from `## Review Focus` have explicit TDD test cases in Tasks C5, B5, B1, B4, and C8.
