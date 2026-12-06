"""Tests for container security policies, shell scripts, Dockerfile, and repo config."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

import pytest

from tests.conftest import REPO_ROOT

SHELL_SCRIPTS = ("qwen-ui", "run", "run-aa", "start")
CLONE_USERNS_MASK = 2114060288


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _iter_allowed_rules(profile: dict):
    for rule in profile.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            yield rule


class TestSeccompProfiles:
    """Policy assertions for seccomp.json and browser-seccomp.json."""

    @pytest.mark.parametrize("filename", ("seccomp.json", "browser-seccomp.json"))
    def test_valid_seccomp_structure(self, filename: str):
        """Both seccomp profiles parse as JSON with SCMP_ACT_ERRNO default action."""
        data = _load_json(REPO_ROOT / filename)
        assert data.get("defaultAction") == "SCMP_ACT_ERRNO"
        assert isinstance(data.get("archMap"), list) and data["archMap"]
        assert isinstance(data.get("syscalls"), list) and data["syscalls"]

    def test_seccomp_forbids_user_namespaces(self):
        """seccomp.json must NOT allow unshare/setns or unmasked clone without CAP_SYS_ADMIN."""
        data = _load_json(REPO_ROOT / "seccomp.json")
        for rule in _iter_allowed_rules(data):
            names = set(rule.get("names", []))
            caps = set((rule.get("includes") or {}).get("caps") or [])
            if "unshare" in names or "setns" in names:
                assert "CAP_SYS_ADMIN" in caps, (
                    f"seccomp.json must not allow unshare/setns without CAP_SYS_ADMIN: {rule}"
                )
            if "clone" in names:
                args = rule.get("args") or []
                is_masked = any(
                    arg.get("op") == "SCMP_CMP_MASKED_EQ"
                    and arg.get("value") == CLONE_USERNS_MASK
                    and arg.get("valueTwo") == 0
                    for arg in args
                )
                assert is_masked or "CAP_SYS_ADMIN" in caps, (
                    f"seccomp.json has unmasked/uncapped clone rule: {rule}"
                )

    @pytest.mark.parametrize("filename", ("seccomp.json", "browser-seccomp.json"))
    def test_seccomp_forbids_io_uring(self, filename: str):
        """Neither seccomp profile may allow io_uring_* syscalls."""
        data = _load_json(REPO_ROOT / filename)
        forbidden = {"io_uring_enter", "io_uring_register", "io_uring_setup"}
        for rule in _iter_allowed_rules(data):
            overlap = forbidden & set(rule.get("names", []))
            assert not overlap, f"{filename} allows dangerous syscalls: {sorted(overlap)}"

    @pytest.mark.parametrize("filename", ("seccomp.json", "browser-seccomp.json"))
    def test_seccomp_forbids_unconditional_ptrace(self, filename: str):
        """Neither seccomp profile may allow ptrace without CAP_SYS_PTRACE."""
        data = _load_json(REPO_ROOT / filename)
        for rule in _iter_allowed_rules(data):
            names = set(rule.get("names", []))
            if "ptrace" in names:
                caps = (rule.get("includes") or {}).get("caps") or []
                assert "CAP_SYS_PTRACE" in caps, (
                    f"{filename} must not allow ptrace without CAP_SYS_PTRACE: {rule}"
                )


class TestAppArmorProfile:
    """Assertions for qwen-browser.apparmor."""

    def test_no_duplicate_signal_rules_and_denies_ptrace(self):
        """qwen-browser.apparmor deduplicates signal rules and denies intra-container ptrace."""
        lines = [
            line.strip()
            for line in (REPO_ROOT / "qwen-browser.apparmor").read_text(encoding="utf-8").splitlines()
        ]
        signal_unconfined = [line for line in lines if line == "signal (receive) peer=unconfined,"]
        assert len(signal_unconfined) == 1, (
            f"Expected exactly 1 'signal (receive) peer=unconfined,' rule, found {len(signal_unconfined)}"
        )
        assert "deny ptrace," in lines
        assert not any(line.startswith("ptrace ") for line in lines)

    def test_apparmor_profile_name_present(self):
        """Profile defines qwen-browser."""
        text = (REPO_ROOT / "qwen-browser.apparmor").read_text(encoding="utf-8")
        assert re.search(r"\bprofile\s+qwen-browser\b", text)


class TestShellScripts:
    """Syntax, shebang, and permission checks for shell entrypoints."""

    @pytest.mark.parametrize("script_name", SHELL_SCRIPTS)
    def test_bash_syntax(self, script_name: str):
        """All shell scripts pass bash -n."""
        script_path = REPO_ROOT / script_name
        assert script_path.is_file(), f"Missing {script_name}"
        proc = subprocess.run(
            ["bash", "-n", str(script_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"bash -n failed for {script_name}: {proc.stderr}"

    @pytest.mark.parametrize("script_name", SHELL_SCRIPTS)
    def test_shebang_and_executable(self, script_name: str):
        """Shell scripts have a bash shebang and executable permission bit."""
        script_path = REPO_ROOT / script_name
        first_line = script_path.read_text(encoding="utf-8").splitlines()[0]
        assert first_line.startswith("#!") and "bash" in first_line, (
            f"{script_name} missing bash shebang: {first_line!r}"
        )
        assert os.access(script_path, os.X_OK), f"{script_name} must be executable"


class TestRepoMetadataAndDockerfile:
    """Assertions for .gitignore, SCOPE.md.example, package.json, and Dockerfile."""

    def test_gitignore_required_entries(self):
        """Verify .gitignore excludes secrets, local files, node_modules, venv, and xauth."""
        lines = {
            line.strip()
            for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        assert "SCOPE.md" in lines
        assert "caido.crt" in lines
        assert "node_modules/" in lines or "node_modules" in lines
        assert any("venv" in entry for entry in lines), ".gitignore must exclude .venv/ or venv/"
        assert any("xauth" in entry for entry in lines), ".gitignore must exclude xauth files"

    def test_scope_example_no_caido_port_collision(self):
        """SCOPE.md.example must not target 127.0.0.1:8080 (collides with Caido)."""
        text = (REPO_ROOT / "SCOPE.md.example").read_text(encoding="utf-8")
        assert "127.0.0.1:8080" not in text
        assert "localhost:8080" not in text

    def test_package_json_valid_and_private(self):
        """package.json is valid JSON, named, private, and defines JS check/test scripts."""
        data = _load_json(REPO_ROOT / "package.json")
        assert isinstance(data.get("name"), str) and data["name"].strip()
        assert data.get("private") is True
        assert "@playwright/mcp" in data.get("dependencies", {})
        scripts = data.get("scripts") or {}
        assert "node --check" in scripts.get("check", "")
        assert "tests/test_web_unit.mjs" in scripts.get("test", "")

    def test_dockerfile_basic_hardening_and_copies(self):
        """Dockerfile pins Python/image deps, builds shell/client/full stages, and runs as UID 10001."""
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert "USER 10001:10001" in text
        assert "FROM base AS shell" in text
        assert "FROM base AS client" in text
        assert "FROM client AS full" in text
        assert "caido-check.py" in text
        assert "qwen_common.py" in text
        assert "qwen_client" in text
        assert "requirements.txt" in text
        assert re.search(r"chmod\s+(?:0?755|\+x)\s+/app/start|COPY\s+--chmod=0?755\s+.*start", text), (
            "Dockerfile must ensure /app/start is executable"
        )
        # Ensure nodejs-wheel is not installed unpinned
        assert not re.search(r"\bnodejs-wheel(?:\s|$)(?![=<>!~])", text), (
            "Dockerfile must not install unpinned nodejs-wheel"
        )

    def test_requirements_and_dockerignore_complete(self):
        """requirements-shell.txt/requirements.txt split deps cleanly and .dockerignore includes all build files."""
        shell_reqs = (REPO_ROOT / "requirements-shell.txt").read_text(encoding="utf-8")
        for pkg in ("mcp==", "httpx=="):
            assert pkg in shell_reqs, f"Missing pinned {pkg} in requirements-shell.txt"
        assert "nodejs-wheel" not in shell_reqs

        reqs = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        assert "-r requirements-shell.txt" in reqs
        for pkg in ("nodejs-wheel==", "nodejs-wheel-binaries=="):
            assert pkg in reqs, f"Missing pinned {pkg} in requirements.txt"

        dev_reqs = (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        assert "-r requirements-shell.txt" in dev_reqs
        for pkg in ("pytest", "ruff", "mypy"):
            assert pkg in dev_reqs

        dockerignore = {
            line.strip()
            for line in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        for entry in (
            "!qwen_common.py",
            "!qwen_client",
            "!caido-check.py",
            "!requirements-shell.txt",
            "!requirements.txt",
            "!shell.py",
            "!start",
        ):
            assert entry in dockerignore, f"Missing {entry} in .dockerignore"

    def test_run_and_qwen_ui_cli_validation(self, tmp_path):
        """run rejects invalid QWEN_SECURITY and qwen-ui validates flags before docker calls."""
        run_text = (REPO_ROOT / "run").read_text(encoding="utf-8")
        for var in (
            "AIMLAPI_BASE_URL",
            "OPENAI_BASE_URL",
            "LLM_MAX_STEPS",
            "LLM_MAX_TOKENS",
            "LLM_NUM_CTX",
            "LLM_NUM_PREDICT",
        ):
            assert var in run_text, f"run missing env forwarding for {var}"
        assert "trap cleanup EXIT INT TERM" in run_text
        assert "--memory" in run_text and "--cpus" in run_text
        assert "size=" in run_text

        qwen_ui_text = (REPO_ROOT / "qwen-ui").read_text(encoding="utf-8")
        assert "--no-cache" in qwen_ui_text
        assert "qwen_common.py" in qwen_ui_text
        assert "qwen_client" in qwen_ui_text

        # Execute CLI validation checks without invoking docker
        bad_run = subprocess.run(
            ["bash", str(REPO_ROOT / "run")],
            env={**os.environ, "QWEN_SECURITY": "secomp"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_run.returncode == 2

        for bad_args in (
            ["--unknown-flag"],
            ["--port", "abc"],
            ["--port", "09"],
            ["--port=09"],
            ["--port", "080"],
            ["--port", "0100000"],
            ["--port=65536"],
            ["--port", "99999"],
            ["--provider", "anthropic"],
            ["--security", "invalid"],
            ["--model"],
        ):
            bad_ui = subprocess.run(
                ["bash", str(REPO_ROOT / "qwen-ui"), *bad_args],
                env={**os.environ, "PATH": "/bin:/usr/bin"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert bad_ui.returncode == 2, f"Expected exit 2 for qwen-ui {bad_args}, got {bad_ui.returncode}"

        help_ui = subprocess.run(
            ["bash", str(REPO_ROOT / "qwen-ui"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert help_ui.returncode == 0
        assert "qwen-ui" in help_ui.stdout

        start_text = (REPO_ROOT / "start").read_text(encoding="utf-8")
        assert "flock" in start_text
        assert "[[ ! -r /ca.crt ]]" in start_text
        assert "SSL_CERT_FILE=" in start_text
        assert "NODE_EXTRA_CA_CERTS=" in start_text

    def test_start_socat_reconnect_and_snapshots_order(self):
        """start keeps serve-shell socket alive across reconnects and defers /tmp/snapshots."""
        start_text = (REPO_ROOT / "start").read_text(encoding="utf-8")
        assert "UNIX-LISTEN:/ipc/mcp,mode=600,fork,unlink-early" in start_text
        serve_idx = start_text.index("== serve-shell")
        snap_idx = start_text.index("/tmp/snapshots")
        assert snap_idx > serve_idx, "/tmp/snapshots should be created after serve-shell branch"

    def test_dockerfile_layer_cache_ordering_and_npm_cleanup(self):
        """Dockerfile installs Go tools before caido.patch and cleans /tmp/home/.npm."""
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert text.index("go install ") < text.index("COPY caido.patch")
        assert "rm -rf /tmp/home/.npm" in text

    def test_qwen_ui_no_build_validates_qwen_image_and_shell_image(self, tmp_path):
        """qwen-ui --no-build checks QWEN_IMAGE and both split client/shell images."""
        app_dir = tmp_path / "app"
        bin_dir = tmp_path / "bin"
        app_dir.mkdir()
        bin_dir.mkdir()

        ui_copy = app_dir / "qwen-ui"
        ui_copy.write_text((REPO_ROOT / "qwen-ui").read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(ui_copy, 0o755)
        (app_dir / "ui_server.py").write_text("# stub\n", encoding="utf-8")

        mock_docker = bin_dir / "docker"
        mock_docker.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  echo '[\"name=seccomp,profile=builtin\"]'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  img=\"${3:-}\"\n"
            "  for ok in ${MOCK_EXISTING_IMAGES:-}; do\n"
            "    [[ \"$img\" == \"$ok\" ]] && exit 0\n"
            "  done\n"
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_docker, 0o755)

        mock_py = bin_dir / "python3"
        mock_py.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        os.chmod(mock_py, 0o755)

        base_env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin"}

        # Missing QWEN_IMAGE fails even when default client image exists
        res_qwen = subprocess.run(
            ["bash", str(ui_copy), "--no-build"],
            env={**base_env, "QWEN_IMAGE": "custom:missing", "MOCK_EXISTING_IMAGES": "qwen-caido-client:1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_qwen.returncode == 1
        assert "custom:missing" in res_qwen.stderr

        # Missing shell image fails when legacy fallback is also absent
        res_shell = subprocess.run(
            ["bash", str(ui_copy), "--no-build"],
            env={**base_env, "MOCK_EXISTING_IMAGES": "qwen-caido-client:1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_shell.returncode == 1
        assert "qwen-caido-shell:1" in res_shell.stderr

        # Valid split images pass --no-build and reach ui_server.py
        res_ok = subprocess.run(
            ["bash", str(ui_copy), "--no-build", "--port", "0"],
            env={**base_env, "MOCK_EXISTING_IMAGES": "qwen-caido-client:1 qwen-caido-shell:1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ok.returncode == 0, res_ok.stderr

    def test_run_early_validation_seccomp_shell_x11_unix_and_volume_retry(self, tmp_path):
        """run validates --help/flags early, secures serve-shell with seccomp.json, parses unix/:N, and retries volume rm."""
        app_dir = tmp_path / "app"
        bin_dir = tmp_path / "bin"
        app_dir.mkdir()
        bin_dir.mkdir()

        run_copy = app_dir / "run"
        run_copy.write_text((REPO_ROOT / "run").read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(run_copy, 0o755)
        for policy in ("seccomp.json", "browser-seccomp.json"):
            (app_dir / policy).write_text((REPO_ROOT / policy).read_text(encoding="utf-8"), encoding="utf-8")
        (app_dir / "SCOPE.md").write_text("# test\n", encoding="utf-8")
        os.chmod(app_dir / "SCOPE.md", 0o644)

        docker_log = tmp_path / "docker.log"
        vol_state = tmp_path / "vol_attempts"
        mock_docker = bin_dir / "docker"
        mock_docker.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  echo '[\"name=seccomp,profile=builtin\"]'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then\n"
            "  echo 'mock-ipc-vol'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"rm\" ]]; then\n"
            "  n=0\n"
            "  [[ -f \"$VOL_STATE\" ]] && n=$(cat \"$VOL_STATE\")\n"
            "  n=$((n + 1))\n"
            "  printf '%s' \"$n\" > \"$VOL_STATE\"\n"
            "  if [[ $n -eq 1 ]]; then exit 1; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then\n"
            "  echo 'mock-shell-cid'\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_docker, 0o755)

        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "VOL_STATE": str(vol_state),
        }

        # --help and bad args exit without calling docker
        help_res = subprocess.run(["bash", str(run_copy), "--help"], env=base_env, capture_output=True, text=True, check=False)
        assert help_res.returncode == 0
        assert not docker_log.exists()

        bad_prov = subprocess.run(["bash", str(run_copy), "--provider", "anthropic"], env=base_env, capture_output=True, text=True, check=False)
        assert bad_prov.returncode == 2
        assert not docker_log.exists()

        # Normal run passes seccomp.json to serve-shell and retries docker volume rm
        ok_res = subprocess.run(["bash", str(run_copy), "--check"], env=base_env, capture_output=True, text=True, check=False)
        assert ok_res.returncode == 0, ok_res.stderr
        logged = docker_log.read_text(encoding="utf-8").splitlines()
        shell_lines = [line for line in logged if " serve-shell" in line]
        assert len(shell_lines) == 1
        assert f"seccomp={app_dir / 'seccomp.json'}" in shell_lines[0]
        vol_rm_lines = [line for line in logged if line.startswith("volume rm mock-ipc-vol")]
        assert len(vol_rm_lines) == 2

        # X11 DISPLAY=unix/:N is parsed as local display (not rejected as malformed)
        xauth_file = tmp_path / "xauth.cookie"
        xauth_file.write_text("cookie", encoding="utf-8")
        os.chmod(xauth_file, 0o644)

        unix_slash = subprocess.run(
            ["bash", str(run_copy), "--check"],
            env={**base_env, "QWEN_XAUTH": str(xauth_file), "DISPLAY": "unix/:99887"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert unix_slash.returncode == 1
        assert "/tmp/.X11-unix/X99887" in unix_slash.stderr

        remote_disp = subprocess.run(
            ["bash", str(run_copy), "--check"],
            env={**base_env, "QWEN_XAUTH": str(xauth_file), "DISPLAY": "evil.host:0"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert remote_disp.returncode == 1
        assert "не удалось безопасно определить локальный X11-сокет" in remote_disp.stderr


def _setup_mock_launcher_env(tmp_path: Path, *, docker_script: str, getfacl_script: str | None = None):
    """Create isolated app_dir + mock docker/python3/getfacl bin_dir in tmp_path."""
    app_dir = tmp_path / "app"
    bin_dir = tmp_path / "bin"
    app_dir.mkdir(exist_ok=True)
    bin_dir.mkdir(exist_ok=True)

    for script_name in ("run", "qwen-ui"):
        dst = app_dir / script_name
        dst.write_text((REPO_ROOT / script_name).read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(dst, 0o755)
    for policy in ("seccomp.json", "browser-seccomp.json", "qwen-browser.apparmor"):
        (app_dir / policy).write_text((REPO_ROOT / policy).read_text(encoding="utf-8"), encoding="utf-8")
    (app_dir / "SCOPE.md").write_text("# test\n", encoding="utf-8")
    os.chmod(app_dir / "SCOPE.md", 0o644)
    (app_dir / "ui_server.py").write_text("# stub\n", encoding="utf-8")

    mock_docker = bin_dir / "docker"
    mock_docker.write_text(docker_script, encoding="utf-8")
    os.chmod(mock_docker, 0o755)

    if getfacl_script is not None:
        mock_getfacl = bin_dir / "getfacl"
        mock_getfacl.write_text(getfacl_script, encoding="utf-8")
        os.chmod(mock_getfacl, 0o755)

    return app_dir, bin_dir


class TestStage2SecurityHardening:
    """Stage 2 regression tests for conditional /state, --require-apparmor, ACLs, and bypass default."""

    def test_bypass_off_by_default_documented_in_launchers_and_readme(self):
        """Help texts and README reflect Bypass Permissions disabled by default."""
        help_run = subprocess.run(["bash", str(REPO_ROOT / "run"), "--help"], capture_output=True, text=True, check=False)
        assert help_run.returncode == 0
        assert "по умолчанию выключено" in help_run.stdout

        help_ui = subprocess.run(["bash", str(REPO_ROOT / "qwen-ui"), "--help"], capture_output=True, text=True, check=False)
        assert help_ui.returncode == 0
        assert "по умолчанию выключено" in help_ui.stdout
        assert "--require-apparmor" in help_ui.stdout

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "по умолчанию выключен" in readme
        assert "qwen-profiles" in readme
        assert "--require-apparmor" in readme

    def test_run_conditional_state_mounts_and_legacy_fallback_warning(self, tmp_path):
        """run mounts qwen-state only for --caido/--caido-login, qwen-profiles for --login, tmpfs otherwise."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  echo '[\"name=seccomp,profile=builtin\"]'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  img=\"${3:-}\"\n"
            "  for ok in ${MOCK_EXISTING_IMAGES:-qwen-caido-client:1 qwen-caido-shell:1}; do\n"
            "    [[ \"$img\" == \"$ok\" ]] && exit 0\n"
            "  done\n"
            "  exit 1\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"inspect\" && \"${3:-}\" == \"qwen-profiles\" ]]; then\n"
            "  if [[ -n \"${MOCK_PROFILES_MISSING:-}\" && ! -f \"$PROFILES_INIT_MARKER\" ]]; then\n"
            "    exit 1\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then\n"
            "  if [[ \"${3:-}\" == \"qwen-profiles\" ]]; then\n"
            "    : > \"$PROFILES_INIT_MARKER\"\n"
            "    echo 'qwen-profiles'\n"
            "  else\n"
            "    echo 'mock-ipc-vol'\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then\n"
            "  echo 'mock-shell-cid'\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        docker_log = tmp_path / "docker.log"
        marker = tmp_path / "profiles_created"
        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "PROFILES_INIT_MARKER": str(marker),
        }

        # 1. Default isolated mode: tmpfs /state only, no qwen-state, no qwen-profiles
        res_iso = subprocess.run(["bash", str(app_dir / "run"), "--check"], env=base_env, capture_output=True, text=True, check=False)
        assert res_iso.returncode == 0, res_iso.stderr
        client_iso = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1 --check" in l][-1]
        assert "/state:rw,nosuid,nodev,mode=0700,uid=10001,gid=10001,size=64m" in client_iso
        assert "qwen-state:/state" not in client_iso
        assert "qwen-profiles:/state/profiles" not in client_iso
        assert "apparmor" in res_iso.stderr.lower()

        # 2. --login without --caido: initializes qwen-profiles with chown 10001:10001 + mounts tmpfs /state + qwen-profiles
        docker_log.unlink()
        res_login = subprocess.run(
            ["bash", str(app_dir / "run"), "--login", "--check"],
            env={**base_env, "MOCK_PROFILES_MISSING": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_login.returncode == 0, res_login.stderr
        logged_login = docker_log.read_text(encoding="utf-8").splitlines()
        assert any("entrypoint chown" in l and "10001:10001 /state/profiles" in l for l in logged_login)
        client_login = [l for l in logged_login if "qwen-caido-client:1 --login --check" in l][-1]
        assert "/state:rw,nosuid,nodev,mode=0700,uid=10001,gid=10001,size=64m" in client_login
        assert "qwen-profiles:/state/profiles" in client_login
        assert "qwen-state:/state" not in client_login

        # 3. --caido: mounts qwen-state:/state
        docker_log.unlink()
        res_caido = subprocess.run(["bash", str(app_dir / "run"), "--caido", "--check"], env=base_env, capture_output=True, text=True, check=False)
        assert res_caido.returncode == 0, res_caido.stderr
        client_caido = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1 --caido --check" in l][-1]
        assert "qwen-state:/state" in client_caido
        assert "qwen-profiles:/state/profiles" not in client_caido

        # 4. --caido-login: mounts qwen-state:/state
        docker_log.unlink()
        res_cl = subprocess.run(["bash", str(app_dir / "run"), "--caido-login"], env=base_env, capture_output=True, text=True, check=False)
        assert res_cl.returncode == 0, res_cl.stderr
        client_cl = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1 --caido-login" in l][-1]
        assert "qwen-state:/state" in client_cl

        # 5. Legacy qwen-caido:1 fallback emits warning
        docker_log.unlink()
        res_legacy = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "MOCK_EXISTING_IMAGES": "qwen-caido:1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_legacy.returncode == 0, res_legacy.stderr
        assert "qwen-caido:1" in res_legacy.stderr

    def test_require_apparmor_fail_closed_in_run_and_qwen_ui(self, tmp_path):
        """--require-apparmor / QWEN_REQUIRE_APPARMOR=1 fails closed without loaded profile and is not leaked to child argv."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  if [[ -n \"${MOCK_AA_ENABLED:-}\" ]]; then\n"
            "    echo '[\"name=apparmor\",\"name=seccomp,profile=builtin\"]'\n"
            "  else\n"
            "    echo '[\"name=seccomp,profile=builtin\"]'\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then\n"
            "  echo 'mock-ipc-vol'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"$*\" == *\"apparmor=qwen-browser --entrypoint true\"* ]]; then\n"
            "  [[ -n \"${MOCK_AA_LOADED:-}\" ]] && exit 0\n"
            "  exit 1\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then\n"
            "  echo 'mock-shell-cid'\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        py_log = tmp_path / "py_args.log"
        mock_py = bin_dir / "python3"
        mock_py.write_text(
            "#!/usr/bin/env bash\n"
            "printf 'REQ=%s\\nARGS=%s\\n' \"${QWEN_REQUIRE_APPARMOR:-}\" \"$*\" > \"$PY_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_py, 0o755)
        docker_log = tmp_path / "docker.log"
        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "PY_LOG": str(py_log),
        }

        # Incompatible QWEN_SECURITY=unconfined -> exit 2
        res_bad_mode = subprocess.run(
            ["bash", str(app_dir / "run"), "--require-apparmor"],
            env={**base_env, "QWEN_SECURITY": "unconfined"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bad_mode.returncode == 2

        # AppArmor disabled in Docker -> fail closed with exit 1 BEFORE volume create
        res_no_aa = subprocess.run(
            ["bash", str(app_dir / "run"), "--require-apparmor", "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_no_aa.returncode == 1
        assert "AppArmor" in res_no_aa.stderr
        assert "volume create" not in docker_log.read_text(encoding="utf-8")

        # qwen-ui --require-apparmor also fails closed when AppArmor is disabled
        ui_no_aa = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build", "--require-apparmor", "--port", "0"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ui_no_aa.returncode == 1
        assert not py_log.exists()

        # AppArmor enabled in Docker, but qwen-browser not loaded -> QWEN_REQUIRE_APPARMOR=1 fails closed (unless host already loaded qwen-browser)
        aa_profiles_path = Path("/sys/kernel/security/apparmor/profiles")
        aa_profiles_readable = False
        host_has_qwen_browser = False
        try:
            aa_text = aa_profiles_path.read_text(encoding="utf-8", errors="replace")
            aa_profiles_readable = True
            host_has_qwen_browser = any(
                line.split(" ", 1)[0].split("\t", 1)[0] == "qwen-browser"
                for line in aa_text.splitlines()
            )
        except OSError:
            pass
        if not host_has_qwen_browser:
            res_env_req = subprocess.run(
                ["bash", str(app_dir / "run"), "--check"],
                env={**base_env, "QWEN_REQUIRE_APPARMOR": "1", "MOCK_AA_ENABLED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_env_req.returncode == 1
            assert "qwen-browser" in res_env_req.stderr

            ui_env_req = subprocess.run(
                ["bash", str(app_dir / "qwen-ui"), "--no-build", "--port", "0"],
                env={**base_env, "QWEN_REQUIRE_APPARMOR": "1", "MOCK_AA_ENABLED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert ui_env_req.returncode == 1
            assert "qwen-browser" in ui_env_req.stderr
            assert not py_log.exists()

        # --require-apparmor is stripped from forwarded container args (verified via --caido-login)
        docker_log.unlink()
        res_cl_req = subprocess.run(
            ["bash", str(app_dir / "run"), "--require-apparmor", "--caido-login"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_cl_req.returncode == 0, res_cl_req.stderr
        cl_lines = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l]
        assert cl_lines and cl_lines[-1].endswith("--caido-login")
        assert "--require-apparmor" not in cl_lines[-1]

        # --bypass-permissions and --no-bypass pass through run forward_args
        docker_log.unlink()
        res_byp = subprocess.run(
            ["bash", str(app_dir / "run"), "--bypass-permissions", "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_byp.returncode == 0, res_byp.stderr
        byp_lines = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l]
        assert byp_lines and "--bypass-permissions --check" in byp_lines[-1]

        # When AppArmor IS enabled & loaded (mock probe when profiles unreadable, or host profile present):
        if not aa_profiles_readable or host_has_qwen_browser:
            docker_log.unlink()
            res_ok = subprocess.run(
                ["bash", str(app_dir / "run"), "--require-apparmor", "--check"],
                env={**base_env, "MOCK_AA_ENABLED": "1", "MOCK_AA_LOADED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_ok.returncode == 0, res_ok.stderr
            client_lines = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l and "--entrypoint true" not in l]
            assert client_lines and "--require-apparmor" not in client_lines[-1]
            assert "apparmor=qwen-browser" in client_lines[-1]

            ui_ok = subprocess.run(
                ["bash", str(app_dir / "qwen-ui"), "--no-build", "--require-apparmor", "--port", "0"],
                env={**base_env, "MOCK_AA_ENABLED": "1", "MOCK_AA_LOADED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert ui_ok.returncode == 0, ui_ok.stderr
            py_out = py_log.read_text(encoding="utf-8")
            assert "REQ=1" in py_out
            assert "--require-apparmor" not in py_out

    def test_run_posix_acl_and_xauth_world_readable_warning(self, tmp_path):
        """run accepts UID 10001 POSIX ACLs on 0600 files, rejects masked ACLs, and warns on o+r QWEN_XAUTH."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-vol'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        getfacl_script = (
            "#!/usr/bin/env bash\n"
            "if [[ \"${MOCK_ACL_MODE:-allow}\" == \"allow\" ]]; then\n"
            "  printf 'user::rw-\\nuser:10001:r--\\ngroup::---\\nmask::r--\\nother::---\\n'\n"
            "else\n"
            "  printf 'user::rw-\\nuser:10001:r--\\t\\t\\t#effective:---\\ngroup::---\\nmask::---\\nother::---\\n'\n"
            "fi\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(
            tmp_path,
            docker_script=docker_script,
            getfacl_script=getfacl_script,
        )
        os.chmod(app_dir / "SCOPE.md", 0o600)
        xauth_file = tmp_path / "xauth.cookie"
        xauth_file.write_text("cookie", encoding="utf-8")
        os.chmod(xauth_file, 0o600)

        base_env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin"}

        # 0600 SCOPE.md + 0600 QWEN_XAUTH allowed via UID 10001 POSIX ACL without o+r warning
        res_acl = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "MOCK_ACL_MODE": "allow", "QWEN_XAUTH": str(xauth_file), "DISPLAY": "unix/:99887"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_acl.returncode == 1
        assert "/tmp/.X11-unix/X99887" in res_acl.stderr
        assert "всем локальным пользователям (o+r)" not in res_acl.stderr

        # Masked ACL (#effective:---) on 0600 QWEN_XAUTH is rejected
        res_masked = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "MOCK_ACL_MODE": "masked", "QWEN_XAUTH": str(xauth_file), "DISPLAY": "unix/:99887"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_masked.returncode == 1
        assert "QWEN_XAUTH должен быть читаем для UID 10001" in res_masked.stderr

        # World-readable 0644 QWEN_XAUTH emits multi-user warning
        os.chmod(xauth_file, 0o644)
        res_world = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "MOCK_ACL_MODE": "allow", "QWEN_XAUTH": str(xauth_file), "DISPLAY": "unix/:99887"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_world.returncode == 1
        assert "всем локальным пользователям (o+r)" in res_world.stderr


def _apparmor_parser_bin() -> str | None:
    return shutil.which("apparmor_parser") or (
        "/usr/sbin/apparmor_parser" if os.access("/usr/sbin/apparmor_parser", os.X_OK) else None
    )


class TestStage3PortabilityAndExecution:
    """Stage 3 tests for launcher portability, start execution, policy delta, and AppArmor syntax."""

    def test_browser_seccomp_policy_delta_against_seccomp(self):
        """browser-seccomp.json differs from seccomp.json ONLY by Chromium sandbox userns/chroot rules."""
        base_rules = {
            json.dumps(r, sort_keys=True)
            for r in _iter_allowed_rules(_load_json(REPO_ROOT / "seccomp.json"))
        }
        browser_rules = {
            json.dumps(r, sort_keys=True)
            for r in _iter_allowed_rules(_load_json(REPO_ROOT / "browser-seccomp.json"))
        }
        added = [json.loads(s) for s in (browser_rules - base_rules)]
        removed = [json.loads(s) for s in (base_rules - browser_rules)]

        assert {tuple(sorted(r.get("names", []))) for r in added} == {
            ("clone", "setns", "unshare"),
            ("chroot",),
        }
        assert {tuple(sorted(r.get("names", []))) for r in removed} == {("chroot",)}

    @pytest.mark.skipif(
        _apparmor_parser_bin() is None or not Path("/etc/apparmor.d/abi/4.0").is_file(),
        reason="apparmor_parser or /etc/apparmor.d/abi/4.0 not available on host",
    )
    def test_apparmor_profile_syntax_valid(self):
        """qwen-browser.apparmor compiles cleanly under apparmor_parser -Q --skip-cache."""
        parser = _apparmor_parser_bin()
        assert parser is not None
        proc = subprocess.run(
            [parser, "-Q", "--skip-cache", str(REPO_ROOT / "qwen-browser.apparmor")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"apparmor_parser failed: {proc.stderr}"

    def test_portable_symlink_resolution_and_non_linux_hints(self, tmp_path):
        """run/run-aa/qwen-ui resolve symlinks even when readlink -f fails, and qwen-ui gates Linux hints."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "echo 'Cannot connect to the Docker daemon' >&2\n"
            "exit 1\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        (app_dir / "run-aa").write_text((REPO_ROOT / "run-aa").read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(app_dir / "run-aa", 0o755)

        # Mock readlink rejecting '-f' (simulating macOS < 12.3 BSD readlink) while still supporting single-arg readlink
        real_readlink = shutil.which("readlink") or "/bin/readlink"
        mock_readlink = bin_dir / "readlink"
        mock_readlink.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"${1:-}\" == \"-f\" ]]; then\n"
            "  echo 'readlink: illegal option -- f' >&2\n"
            "  exit 1\n"
            "fi\n"
            f"exec {real_readlink} \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(mock_readlink, 0o755)

        mock_uname = bin_dir / "uname"
        mock_uname.write_text("#!/usr/bin/env bash\necho 'Darwin'\n", encoding="utf-8")
        os.chmod(mock_uname, 0o755)

        links_dir = tmp_path / "links"
        links_dir.mkdir()
        ui_link = links_dir / "qwen-ui"
        run_link = links_dir / "run"
        run_aa_link = links_dir / "run-aa"
        ui_link.symlink_to(app_dir / "qwen-ui")
        run_link.symlink_to(app_dir / "run")
        run_aa_link.symlink_to(app_dir / "run-aa")

        env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin"}

        # qwen-ui resolves symlink without readlink -f and shows Docker Desktop hint (no systemctl/usermod) on Darwin
        res_ui = subprocess.run(["bash", str(ui_link)], env=env, capture_output=True, text=True, check=False)
        assert res_ui.returncode == 1
        assert "Docker Desktop" in res_ui.stderr
        assert "systemctl" not in res_ui.stderr
        assert "usermod" not in res_ui.stderr

        # run resolves symlink without readlink -f
        res_run = subprocess.run(["bash", str(run_link), "--help"], env=env, capture_output=True, text=True, check=False)
        assert res_run.returncode == 0
        assert "Использование: run" in res_run.stdout

        # run-aa resolves symlink without readlink -f and delegates to run
        res_aa = subprocess.run(["bash", str(run_aa_link), "--help"], env=env, capture_output=True, text=True, check=False)
        assert res_aa.returncode == 0
        assert "Использование: run" in res_aa.stdout

    def test_run_missing_seccomp_and_provider_network_forwarding(self, tmp_path):
        """run fails clearly when seccomp.json is missing and isolates provider keys + --network flags."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-vol'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        docker_log = tmp_path / "docker.log"
        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "AIMLAPI_API_KEY": "sk-aiml-secret",
            "OPENAI_API_KEY": "sk-openai-secret",
        }

        # --network and --provider aimlapi forwarding
        res_aiml = subprocess.run(
            ["bash", str(app_dir / "run"), "--network", "--provider", "aimlapi", "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_aiml.returncode == 0, res_aiml.stderr
        logged = docker_log.read_text(encoding="utf-8").splitlines()
        shell_cmd = [l for l in logged if " serve-shell" in l][-1]
        client_cmd = [l for l in logged if "qwen-caido-client:1" in l][-1]
        assert "--network bridge" in shell_cmd
        assert "-e AIMLAPI_API_KEY" in client_cmd
        assert "OPENAI_API_KEY" not in client_cmd

        # Missing seccomp.json fails clearly before starting any container
        (app_dir / "seccomp.json").unlink()
        res_missing = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_missing.returncode == 1
        assert "seccomp.json" in res_missing.stderr

    def test_start_serve_shell_ca_crt_and_flock_execution(self, tmp_path):
        """Execute start for serve-shell, unreadable/readable /ca.crt + certutil bundle, and flock contention."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        home_dir = tmp_path / "home"

        # 1. Real start serve-shell branch with mocked socat
        socat_log = tmp_path / "socat.log"
        mock_socat = bin_dir / "socat"
        mock_socat.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" > \"$SOCAT_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_socat, 0o755)

        res_shell = subprocess.run(
            ["bash", str(REPO_ROOT / "start"), "serve-shell"],
            env={**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin", "HOME": str(home_dir), "SOCAT_LOG": str(socat_log)},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_shell.returncode == 0, res_shell.stderr
        assert "UNIX-LISTEN:/ipc/mcp,mode=600,fork,unlink-early" in socat_log.read_text(encoding="utf-8")

        # 2. Remap container root paths (/state, /ca.crt, /tmp/..., /venv/bin/python, /app/client.py) into tmp_path
        sandbox_root = tmp_path / "rootfs"
        state_dir = sandbox_root / "state"
        snaps_dir = sandbox_root / "snapshots"
        ca_crt = sandbox_root / "ca.crt"
        ca_bundle = sandbox_root / "ca-bundle.crt"
        stub_client = sandbox_root / "client.py"
        sandbox_root.mkdir()
        stub_client.write_text("# stub\n", encoding="utf-8")

        start_src = (REPO_ROOT / "start").read_text(encoding="utf-8")
        remapped = (
            start_src.replace("/state", str(state_dir))
            .replace("/ca.crt", str(ca_crt))
            .replace("/tmp/snapshots", str(snaps_dir))
            .replace("/tmp/ca-bundle.crt", str(ca_bundle))
            .replace("/venv/bin/python", str(bin_dir / "mock_python"))
            .replace("/app/client.py", str(stub_client))
            .replace("/etc/ssl/certs/ca-certificates.crt", str(sandbox_root / "sys-ca.crt"))
        )
        start_copy = tmp_path / "start_sandbox"
        start_copy.write_text(remapped, encoding="utf-8")
        os.chmod(start_copy, 0o755)

        certutil_log = tmp_path / "certutil.log"
        mock_certutil = bin_dir / "certutil"
        mock_certutil.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" >> \"$CERTUTIL_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_certutil, 0o755)

        client_env_log = tmp_path / "client_env.log"
        mock_python = bin_dir / "mock_python"
        mock_python.write_text(
            "#!/usr/bin/env bash\n"
            "printf 'SSL=%s\\nNODE=%s\\nARGS=%s\\n' \"${SSL_CERT_FILE:-}\" \"${NODE_EXTRA_CA_CERTS:-}\" \"$*\" > \"$CLIENT_ENV_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_python, 0o755)

        start_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "HOME": str(home_dir),
            "CERTUTIL_LOG": str(certutil_log),
            "CLIENT_ENV_LOG": str(client_env_log),
        }

        ca_crt.write_text("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n", encoding="utf-8")

        # Unreadable /ca.crt (0000) fails cleanly with UID error (skip if running as root where -r is always true)
        if os.geteuid() != 0:
            os.chmod(ca_crt, 0o000)
            res_unreadable = subprocess.run(["bash", str(start_copy), "--check"], env=start_env, capture_output=True, text=True, check=False)
            assert res_unreadable.returncode == 1
            assert "недоступен для чтения" in res_unreadable.stderr

        # Readable /ca.crt generates certutil NSS DB + SSL_CERT_FILE bundle + NODE_EXTRA_CA_CERTS
        os.chmod(ca_crt, 0o644)
        (sandbox_root / "sys-ca.crt").write_text("SYSTEM_CA\n", encoding="utf-8")
        res_ca_ok = subprocess.run(["bash", str(start_copy), "--check"], env=start_env, capture_output=True, text=True, check=False)
        assert res_ca_ok.returncode == 0, res_ca_ok.stderr
        cu_lines = certutil_log.read_text(encoding="utf-8")
        assert "-N --empty-password" in cu_lines
        assert "-A -d sql:" in cu_lines and "-n Caido" in cu_lines
        assert "SYSTEM_CA" in ca_bundle.read_text(encoding="utf-8")
        assert "MOCK" in ca_bundle.read_text(encoding="utf-8")
        cenv = client_env_log.read_text(encoding="utf-8")
        assert f"SSL={ca_bundle}" in cenv
        assert f"NODE={ca_crt}" in cenv

        # --login flock contention fails with exit 1 when lock is held
        lock_path = state_dir / "profiles" / "logged-in.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("w", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                res_locked = subprocess.run(["bash", str(start_copy), "--login"], env=start_env, capture_output=True, text=True, check=False)
                assert res_locked.returncode == 1
                assert "уже используется" in res_locked.stderr
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class TestStage4DevExAndTooling:
    """Stage 4 tests for split requirements, pyproject.toml, CI enforcement, and qwen-ui rebuild flags."""

    def test_dockerfile_uses_split_requirements_without_grep_hack(self):
        """Dockerfile shell stage copies requirements-shell.txt directly instead of grep -vE."""
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert "COPY requirements-shell.txt" in text
        assert "grep -vE" not in text

    def test_pyproject_toml_valid_with_ruff_mypy_pytest(self):
        """pyproject.toml parses cleanly and configures ruff, mypy, and pytest for Python 3.12."""
        cfg = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        tool = cfg.get("tool") or {}
        assert (tool.get("ruff") or {}).get("target-version") == "py312"
        assert (tool.get("mypy") or {}).get("python_version") == "3.12"
        assert "tests" in ((tool.get("pytest") or {}).get("ini_options") or {}).get("testpaths", [])

    def test_ci_workflow_enforces_real_mcp_js_tests_shellcheck_and_docker_build(self):
        """CI installs requirements-dev/shell (real mcp), fails on missing node/shellcheck, runs npm test and docker build."""
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        assert "requirements-dev.txt" in ci_text or "requirements-shell.txt" in ci_text
        assert "ruff check" in ci_text
        assert "shellcheck is required in CI" in ci_text
        assert "node is required in CI" in ci_text
        assert "npm run check" in ci_text
        assert "npm test" in ci_text
        assert "docker build --target shell" in ci_text

    def test_qwen_ui_force_rebuild_and_no_build_env_sync(self, tmp_path):
        """--rebuild / QWEN_FORCE_REBUILD=1 triggers --no-cache docker build and exports QWEN_FORCE_REBUILD=1."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        py_log = tmp_path / "py_env.log"
        mock_py = bin_dir / "python3"
        mock_py.write_text(
            "#!/usr/bin/env bash\n"
            "printf 'REBUILD=%s\\nNOBUILD=%s\\n' \"${QWEN_FORCE_REBUILD:-}\" \"${QWEN_NO_BUILD:-}\" > \"$PY_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_py, 0o755)
        docker_log = tmp_path / "docker.log"
        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "PY_LOG": str(py_log),
        }

        res_conflict = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build"],
            env={**base_env, "QWEN_FORCE_REBUILD": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_conflict.returncode == 2

        res_rebuild = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--rebuild", "--port", "0"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_rebuild.returncode == 0, res_rebuild.stderr
        builds = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")]
        assert len(builds) == 2
        assert all("--no-cache" in b for b in builds)
        assert "REBUILD=1" in py_log.read_text(encoding="utf-8")
