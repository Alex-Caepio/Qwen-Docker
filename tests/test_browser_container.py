"""Tests for Variant 2 embedded VNC container stack (Dockerfile, start, run, docker_ops)."""

from __future__ import annotations

import os
from pathlib import Path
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
    xvnc_log = tmp_path / "xvnc.log"
    wm_out_log = tmp_path / "matchbox.log"

    (bin_dir / "Xvnc").write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$*\" > {args_log}\n"
        f"env > {env_log}\n"
        f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{vnc_dir}/vnc.sock'); time.sleep(2)\" &\n"
        f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{x11_dir}/X99'); time.sleep(2)\" &\n"
        "wait\n",
        encoding="utf-8",
    )
    os.chmod(bin_dir / "Xvnc", 0o755)
    (bin_dir / "matchbox-window-manager").write_text(
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > {wm_log}\nsleep 2\n",
        encoding="utf-8",
    )
    os.chmod(bin_dir / "matchbox-window-manager", 0o755)
    (bin_dir / "mock_python").write_text(
        "#!/usr/bin/env bash\n"
        f"for _ in $(seq 1 50); do [[ -s {wm_log} ]] && break; sleep 0.02; done\n"
        "printf 'CLIENT_OK\\n'\n",
        encoding="utf-8",
    )
    os.chmod(bin_dir / "mock_python", 0o755)

    start_src = (REPO_ROOT / "start").read_text(encoding="utf-8")
    remapped = (
        start_src.replace("/state", str(state_dir))
        .replace("/tmp/snapshots", str(snaps_dir))
        .replace("/tmp/.X11-unix", str(x11_dir))
        .replace("/tmp/.X99-lock", str(sandbox_root / "X99-lock"))
        .replace("/tmp/xvnc.log", str(xvnc_log))
        .replace("/tmp/matchbox.log", str(wm_out_log))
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
        env={
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "HOME": str(tmp_path / "home"),
            "QWEN_VNC_SOCKET": "/tmp/evil.sock",
        },
        capture_output=True,
        text=True,
        check=False,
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
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert res_ok.stdout.strip() == "CLIENT_OK"
    xvnc_args = args_log.read_text(encoding="utf-8")
    assert "-rfbunixmode 0666" in xvnc_args
    assert "-nolisten tcp" in xvnc_args
    assert "-SecurityTypes None" in xvnc_args
    assert "-AlwaysShared" in xvnc_args
    assert "AIMLAPI_API_KEY" not in env_log.read_text(encoding="utf-8")
    assert "-use_titlebar yes" in wm_log.read_text(encoding="utf-8")


def test_create_vnc_socket_dir_permissions_and_cleanup(tmp_path, monkeypatch):
    from qwen_ui_server import docker_ops

    def fake_mkdtemp(prefix=""):
        d = tmp_path / f"{prefix}1"
        d.mkdir(parents=True, exist_ok=True)
        return str(d)

    monkeypatch.setattr(docker_ops.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(docker_ops.shutil, "which", lambda _name: None)
    vdir = docker_ops.create_vnc_socket_dir(rootless=True)
    assert os.stat(vdir.parent_dir).st_mode & 0o777 == 0o700
    assert os.stat(vdir.vnc_dir).st_mode & 0o777 == 0o777
    assert vdir.socket_path == os.path.join(vdir.vnc_dir, "vnc.sock")

    res = docker_ops.SessionResources(1)
    res.vnc_socket_dir = vdir
    res.cleanup_once()
    assert not Path(vdir.parent_dir).exists()


def test_create_vnc_socket_dir_uses_setfacl_when_not_rootless(tmp_path, monkeypatch):
    from qwen_ui_server import docker_ops

    def fake_mkdtemp(prefix=""):
        d = tmp_path / f"{prefix}acl"
        d.mkdir(parents=True, exist_ok=True)
        return str(d)

    acl_calls = []
    monkeypatch.setattr(docker_ops.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(docker_ops.shutil, "which", lambda name: "/usr/bin/setfacl" if name == "setfacl" else None)

    def fake_run(cmd, **_kw):
        acl_calls.append(cmd)
        return type("Res", (), {"returncode": 0})()

    monkeypatch.setattr(docker_ops.subprocess, "run", fake_run)
    vdir = docker_ops.create_vnc_socket_dir(rootless=False)
    try:
        assert os.stat(vdir.parent_dir).st_mode & 0o777 == 0o700
        assert os.stat(vdir.vnc_dir).st_mode & 0o777 == 0o700
        assert acl_calls == [["/usr/bin/setfacl", "-m", "u:10001:rwx", vdir.vnc_dir]]
    finally:
        vdir.close()


def test_build_client_container_cmd_vnc_replaces_xauth_and_disables_in_seccomp(tmp_path, monkeypatch):
    from qwen_ui_server.docker_ops import build_client_container_cmd, build_child_env
    from qwen_ui_server.constants import CLIENT_IMAGE_NAME

    xauth = tmp_path / "xauth"
    xauth.write_text("cookie", encoding="utf-8")
    os.chmod(xauth, 0o644)
    monkeypatch.setenv("QWEN_XAUTH", str(xauth))
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("QWEN_VNC_SOCKET", "/stale/vnc.sock")
    monkeypatch.setenv("QWEN_VNC_GEOMETRY", "1920x1080")
    monkeypatch.setenv("QWEN_UI_PORT", "9999")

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
    img_idx = cmd_auto.index(CLIENT_IMAGE_NAME)
    assert f"{vnc_dir}:/vnc:rw,z" in cmd_auto[:img_idx]
    assert "QWEN_VNC_SOCKET=/vnc/vnc.sock" in cmd_auto[:img_idx]
    assert "DISPLAY=:99" in cmd_auto[:img_idx]
    assert "QWEN_UI_PORT=8765" in cmd_auto[:img_idx]
    assert f"{xauth}:/xauth:ro,z" not in cmd_auto
    assert "XAUTHORITY=/xauth" not in cmd_auto
    assert "qwen-profiles:/state/profiles" in cmd_auto[:img_idx]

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
    assert "QWEN_VNC_GEOMETRY" not in env_out
    assert "QWEN_UI_PORT" not in env_out


def test_playwright_args_seccomp_no_sandbox_proxy_loopback_and_login_lock_cleanup(
    tmp_path, monkeypatch
):
    """build_playwright_args switches to --no-sandbox for seccomp, routes loopback through proxy, and cleans --login locks safely."""
    import types
    from qwen_client import mcp_tools as qmcp

    cur = types.SimpleNamespace(login=False)
    monkeypatch.delenv("QWEN_SECURITY", raising=False)
    args_default = qmcp.build_playwright_args(cur, proxy_port=8123, virtual_display=True)
    assert "--sandbox" in args_default
    assert "--no-sandbox" not in args_default
    idx_proxy = args_default.index("--proxy-server")
    assert args_default[idx_proxy + 1] == "http://127.0.0.1:8123"
    idx_bypass = args_default.index("--proxy-bypass")
    assert args_default[idx_bypass + 1] == "<-loopback>"

    monkeypatch.setenv("QWEN_SECURITY", "seccomp")
    args_seccomp = qmcp.build_playwright_args(cur, proxy_port=9001, virtual_display=False)
    assert "--no-sandbox" in args_seccomp
    assert "--sandbox" not in args_seccomp
    assert "--proxy-bypass" in args_seccomp and "<-loopback>" in args_seccomp

    missing_dir = tmp_path / "missing-logged-in"
    qmcp.cleanup_profile_locks(missing_dir, create=False)
    assert not missing_dir.exists()

    login_dir = tmp_path / "logged-in"
    login_dir.mkdir()
    for name in ("SingletonLock", "SingletonSocket", "SingletonCookie", "Preferences"):
        (login_dir / name).write_text("x", encoding="utf-8")
    qmcp.cleanup_profile_locks(login_dir, create=False)
    assert not (login_dir / "SingletonLock").exists()
    assert not (login_dir / "SingletonSocket").exists()
    assert not (login_dir / "SingletonCookie").exists()
    assert (login_dir / "Preferences").exists()
