"""Tests for container security policies, shell scripts, Dockerfile, and repo config."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import shlex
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
        """Both seccomp profiles parse as JSON with SCMP_ACT_ERRNO, ENOSYS defaultErrnoRet, and trailing newline."""
        raw_text = (REPO_ROOT / filename).read_text(encoding="utf-8")
        assert raw_text.endswith("\n"), f"{filename} must end with a trailing newline"
        data = json.loads(raw_text)
        assert data.get("defaultAction") == "SCMP_ACT_ERRNO"
        assert data.get("defaultErrnoRet") == 38
        assert isinstance(data.get("archMap"), list) and data["archMap"]
        assert isinstance(data.get("syscalls"), list) and data["syscalls"]

    @pytest.mark.parametrize("filename", ("seccomp.json", "browser-seccomp.json"))
    def test_seccomp_forbids_unconditional_setns(self, filename: str):
        """Neither seccomp.json nor browser-seccomp.json may allow setns without CAP_SYS_ADMIN."""
        data = _load_json(REPO_ROOT / filename)
        for rule in _iter_allowed_rules(data):
            names = set(rule.get("names", []))
            caps = set((rule.get("includes") or {}).get("caps") or [])
            if "setns" in names:
                assert "CAP_SYS_ADMIN" in caps, (
                    f"{filename} must not allow setns without CAP_SYS_ADMIN: {rule}"
                )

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

    @pytest.mark.parametrize("filename", ("seccomp.json", "browser-seccomp.json"))
    def test_seccomp_restricts_socket_address_families(self, filename: str):
        """Both seccomp profiles constrain socket() to AF_UNIX/AF_INET/AF_INET6/AF_NETLINK and deny PACKET/ALG/VSOCK."""
        data = _load_json(REPO_ROOT / filename)
        allow_families: set[int] = set()
        deny_families: set[int] = set()
        for rule in data.get("syscalls", []):
            if "socket" not in rule.get("names", []):
                continue
            args = rule.get("args") or []
            if rule.get("action") == "SCMP_ACT_ALLOW":
                assert args, f"{filename} must not allow socket() unconditionally: {rule}"
                for arg in args:
                    if arg.get("index") == 0 and arg.get("op") == "SCMP_CMP_EQ":
                        allow_families.add(int(arg["value"]))
            elif rule.get("action") == "SCMP_ACT_ERRNO":
                for arg in args:
                    if arg.get("index") == 0 and arg.get("op") == "SCMP_CMP_EQ":
                        deny_families.add(int(arg["value"]))
        assert {1, 2, 10, 16}.issubset(allow_families)
        assert {17, 38, 40}.issubset(deny_families)
        assert not (allow_families & deny_families)


class TestAppArmorProfile:
    """Assertions for qwen-browser.apparmor and AppArmor 3.x fallback qwen-browser-aa3.apparmor."""

    @pytest.mark.parametrize("profile_name", ("qwen-browser.apparmor", "qwen-browser-aa3.apparmor"))
    def test_no_duplicate_signal_rules_and_denies_ptrace_and_raw_packet(self, profile_name: str):
        """AppArmor profiles deduplicate signal rules and deny ptrace, packet, and raw network sockets."""
        lines = [
            line.strip()
            for line in (REPO_ROOT / profile_name).read_text(encoding="utf-8").splitlines()
        ]
        signal_unconfined = [line for line in lines if line == "signal (receive) peer=unconfined,"]
        assert len(signal_unconfined) == 1, (
            f"Expected exactly 1 'signal (receive) peer=unconfined,' rule in {profile_name}, found {len(signal_unconfined)}"
        )
        assert "deny ptrace," in lines
        assert "deny network packet," in lines
        assert "deny network raw," in lines
        assert not any(line.startswith("ptrace ") for line in lines)

    def test_apparmor_profile_name_present_and_aa3_fallback_omits_abi4_userns(self):
        """Both profiles define qwen-browser, and aa3 fallback omits abi/4.0 and userns."""
        aa4_text = (REPO_ROOT / "qwen-browser.apparmor").read_text(encoding="utf-8")
        assert re.search(r"\bprofile\s+qwen-browser\b", aa4_text)
        assert "abi <abi/4.0>," in aa4_text
        assert "userns," in aa4_text

        aa3_text = (REPO_ROOT / "qwen-browser-aa3.apparmor").read_text(encoding="utf-8")
        assert re.search(r"\bprofile\s+qwen-browser\b", aa3_text)
        assert "abi <abi/4.0>" not in aa3_text
        assert "userns," not in aa3_text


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

    def test_shell_helpers_syntax_and_launcher_deduplication(self):
        """shell_helpers.sh passes bash -n and is sourced by run, run-aa, and qwen-ui without duplicating resolve_realpath."""
        helpers_path = REPO_ROOT / "shell_helpers.sh"
        assert helpers_path.is_file()
        proc = subprocess.run(["bash", "-n", str(helpers_path)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"bash -n failed for shell_helpers.sh: {proc.stderr}"
        for name in ("run", "run-aa", "qwen-ui"):
            src = (REPO_ROOT / name).read_text(encoding="utf-8")
            assert "shell_helpers.sh" in src, f"{name} must source shell_helpers.sh"
            assert "resolve_realpath()" not in src, f"{name} must not duplicate resolve_realpath()"


class TestRepoMetadataAndDockerfile:
    """Assertions for .gitignore, SCOPE.md.example, package.json, and Dockerfile."""

    def test_gitignore_required_entries(self):
        """Verify .gitignore excludes secrets, local files, node_modules, venv, and xauth, and drops Caido entries."""
        lines = {
            line.strip()
            for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        assert "SCOPE.md" in lines
        assert "caido.crt" not in lines
        assert "node_modules/" in lines or "node_modules" in lines
        assert any("venv" in entry for entry in lines), ".gitignore must exclude .venv/ or venv/"
        assert any("xauth" in entry for entry in lines), ".gitignore must exclude xauth files"

    def test_scope_example_uses_safe_placeholder_targets(self):
        """SCOPE.md.example keeps optional ## Разрешённые цели commented out on fresh install without Caido/metadata gaps."""
        from qwen_common import parse_scope_target_entries

        text = (REPO_ROOT / "SCOPE.md.example").read_text(encoding="utf-8")
        assert "127.0.0.1:8080" not in text
        assert "localhost:8080" not in text
        assert "caido" not in text.lower()
        assert "# ## Разрешённые цели" in text
        assert "169.254.0.0/16" in text
        assert parse_scope_target_entries(text) == []
        active_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert "## Разрешённые цели" not in active_lines
        assert "## Разрешённые изменения" not in active_lines
        assert "## Разрешённые локальные адреса" not in active_lines

    def test_package_json_valid_and_private(self):
        """package.json is valid JSON, named, private, and defines JS check/test scripts."""
        data = _load_json(REPO_ROOT / "package.json")
        assert isinstance(data.get("name"), str) and data["name"].strip()
        assert data.get("private") is True
        assert "@playwright/mcp" in data.get("dependencies", {})
        scripts = data.get("scripts") or {}
        assert "node --check" in scripts.get("check", "")
        command = shlex.split(scripts.get("test", ""))
        assert command[:2] == ["node", "--test"]
        selected = {path for pattern in command[2:] for path in REPO_ROOT.glob(pattern)}
        expected = set((REPO_ROOT / "tests").glob("test_*.mjs"))
        assert REPO_ROOT / "tests/test_web_unit.mjs" in expected
        assert selected == expected

    def test_dockerfile_basic_hardening_and_copies(self):
        """Dockerfile pins Python/image deps, builds shell/client/full stages without Caido, and runs as UID 10001."""
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert "USER 10001:10001" in text
        assert "FROM base AS shell" in text
        assert "FROM base AS client" in text
        assert "FROM client AS full" in text
        shell_stage = text.split("FROM base AS shell", 1)[1].split("FROM base AS client", 1)[0]
        assert "qwen_common.py" in shell_stage, "shell stage must copy qwen_common.py required by shell.py"
        assert "caido" not in text.lower()
        assert "libnss3-tools" not in text
        assert "/state/auth" not in text
        assert "qwen_common.py" in text
        assert "qwen_client" in text
        assert "requirements.txt" in text
        assert "useradd -l -M" in text
        assert "chmod a-s" in text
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
            "!requirements-shell.txt",
            "!requirements.txt",
            "!shell.py",
            "!start",
        ):
            assert entry in dockerignore, f"Missing {entry} in .dockerignore"
        assert "!caido-check.py" not in dockerignore
        assert "!caido.patch" not in dockerignore

    def test_run_and_qwen_ui_cli_validation(self, tmp_path):
        """run rejects invalid QWEN_SECURITY/Caido flags and qwen-ui validates flags before docker calls."""
        run_text = (REPO_ROOT / "run").read_text(encoding="utf-8")
        for var in (
            "AIMLAPI_BASE_URL",
            "OPENAI_BASE_URL",
            "LLM_HISTORY_LIMIT",
            "LLM_MAX_STEPS",
            "LLM_MAX_TOKENS",
            "LLM_TIMEOUT",
            "LLM_READ_TIMEOUT",
            "LLM_TEMPERATURE",
            "LLM_TOKEN_LIMIT",
        ):
            assert var in run_text, f"run missing env forwarding for {var}"
        for removed_var in (
            "OLLAMA_URL",
            "LLM_NUM_CTX",
            "LLM_NUM_PREDICT",
            "CAIDO_URL",
            "CAIDO_AUTH_HOME",
            "caido.crt",
            "qwen-state",
            "--caido",
            "--caido-login",
            "--proxy",
        ):
            assert removed_var not in run_text, f"run must not contain {removed_var}"
        assert "trap cleanup EXIT INT TERM" in run_text
        assert "--memory" in run_text and "--cpus" in run_text
        assert "size=" in run_text

        qwen_ui_text = (REPO_ROOT / "qwen-ui").read_text(encoding="utf-8")
        assert "--no-cache" in qwen_ui_text
        assert "qwen_common.py" in qwen_ui_text
        assert "qwen_client" in qwen_ui_text
        assert "ollama" not in qwen_ui_text.lower()
        for removed_ui in ("--caido", "--proxy", "caido-check.py", "caido.patch", "Qwen + Caido"):
            assert removed_ui not in qwen_ui_text, f"qwen-ui must not contain {removed_ui}"

        # shell_helpers.sh qwen_validate_provider allows only aimlapi/openai and rejects ollama
        helpers_path = REPO_ROOT / "shell_helpers.sh"
        for good_prov, expected in (("aimlapi", "aimlapi"), ("AIMLAPI", "aimlapi"), ("openai", "openai"), ("OpenAI", "openai")):
            res_good = subprocess.run(
                ["bash", "-c", f'source "{helpers_path}" && qwen_validate_provider "$1"', "_", good_prov],
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_good.returncode == 0, res_good.stderr
            assert res_good.stdout.strip() == expected
        for bad_prov in ("ollama", "OLLAMA", "anthropic", ""):
            res_bad = subprocess.run(
                ["bash", "-c", f'source "{helpers_path}" && qwen_validate_provider "$1"', "_", bad_prov],
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_bad.returncode == 2
            assert "aimlapi, openai" in res_bad.stderr
            assert "ollama" not in res_bad.stderr.lower().replace(bad_prov.lower(), "")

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
            ["--caido"],
            ["--proxy"],
            ["--port", "abc"],
            ["--port", "09"],
            ["--port=09"],
            ["--port", "080"],
            ["--port", "0100000"],
            ["--port=65536"],
            ["--port", "99999"],
            ["--provider", "anthropic"],
            ["--provider", "ollama"],
            ["--provider=ollama"],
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

        for removed_run_flag in (["--caido"], ["--caido-login"], ["--proxy"]):
            bad_run_flag = subprocess.run(
                ["bash", str(REPO_ROOT / "run"), *removed_run_flag],
                env={**os.environ, "PATH": "/bin:/usr/bin"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert bad_run_flag.returncode == 2, f"Expected exit 2 for run {removed_run_flag}"

        help_ui = subprocess.run(
            ["bash", str(REPO_ROOT / "qwen-ui"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert help_ui.returncode == 0
        assert "qwen-ui" in help_ui.stdout
        assert "aimlapi" in help_ui.stdout
        assert "openai" in help_ui.stdout
        assert "ollama" not in help_ui.stdout.lower()
        assert "caido" not in help_ui.stdout.lower().replace("qwen-caido-", "")

        start_text = (REPO_ROOT / "start").read_text(encoding="utf-8")
        assert "flock" in start_text
        for removed_start in ("/ca.crt", "/state/auth", "certutil", "--caido-login", "caido"):
            assert removed_start not in start_text.lower()

    def test_start_socat_reconnect_and_snapshots_order(self):
        """start keeps serve-shell socket alive across reconnects and defers /tmp/snapshots."""
        start_text = (REPO_ROOT / "start").read_text(encoding="utf-8")
        assert "UNIX-LISTEN:/ipc/mcp,mode=600,fork,unlink-early" in start_text
        serve_idx = start_text.index("== serve-shell")
        snap_idx = start_text.index("/tmp/snapshots")
        assert snap_idx > serve_idx, "/tmp/snapshots should be created after serve-shell branch"

    def test_dockerfile_layer_cache_ordering_and_npm_cleanup(self):
        """Dockerfile strips Go tools without caido-mcp-server, orders client Python/App copies after npm ci, and cleans /tmp/home/.npm."""
        text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert "waybackurls" in text and "subfinder" in text
        assert "caido.patch" not in text
        assert "caido-mcp-server" not in text
        assert "-trimpath" in text
        assert '-ldflags="-s -w"' in text
        assert "rm -rf /tmp/home/.npm" in text
        client_stage = text.split("FROM base AS client", 1)[1].split("FROM client AS full", 1)[0]
        assert client_stage.index("npm ci") < client_stage.index("COPY qwen_client/")
        full_stage = text.split("FROM client AS full", 1)[1]
        assert "chmod 0755 /app/start" not in full_stage

    def test_qwen_ui_no_build_validates_qwen_image_and_shell_image(self, tmp_path):
        """qwen-ui --no-build checks QWEN_IMAGE and both split client/shell images."""
        app_dir = tmp_path / "app"
        bin_dir = tmp_path / "bin"
        app_dir.mkdir()
        bin_dir.mkdir()

        ui_copy = app_dir / "qwen-ui"
        ui_copy.write_text((REPO_ROOT / "qwen-ui").read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(ui_copy, 0o755)
        (app_dir / "shell_helpers.sh").write_text((REPO_ROOT / "shell_helpers.sh").read_text(encoding="utf-8"), encoding="utf-8")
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
        (app_dir / "shell_helpers.sh").write_text((REPO_ROOT / "shell_helpers.sh").read_text(encoding="utf-8"), encoding="utf-8")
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
            k: v
            for k, v in os.environ.items()
            if k not in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY", "LLM_PROVIDER")
        }
        base_env.update(
            {
                "PATH": f"{bin_dir}:/bin:/usr/bin",
                "DOCKER_LOG": str(docker_log),
                "VOL_STATE": str(vol_state),
            }
        )

        # --help and bad args exit without calling docker
        help_res = subprocess.run(["bash", str(run_copy), "--help"], env=base_env, capture_output=True, text=True, check=False)
        assert help_res.returncode == 0
        assert "aimlapi" in help_res.stdout
        assert "openai" in help_res.stdout
        assert "AIMLAPI_API_KEY" in help_res.stdout
        assert "OPENAI_API_KEY" in help_res.stdout
        assert "ollama" not in help_res.stdout.lower()
        assert not docker_log.exists()

        for bad_prov_args, extra_env in (
            (["--provider", "anthropic"], {}),
            (["--provider", "ollama"], {}),
            (["--provider=ollama"], {}),
            (["--check"], {"LLM_PROVIDER": "ollama"}),
        ):
            bad_prov = subprocess.run(
                ["bash", str(run_copy), *bad_prov_args],
                env={**base_env, **extra_env},
                capture_output=True,
                text=True,
                check=False,
            )
            assert bad_prov.returncode == 2
            assert not docker_log.exists()

        # Normal --check works without API key, passes seccomp.json to serve-shell and retries docker volume rm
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
    (app_dir / "shell_helpers.sh").write_text((REPO_ROOT / "shell_helpers.sh").read_text(encoding="utf-8"), encoding="utf-8")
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
        for var in ("LLM_TIMEOUT", "LLM_READ_TIMEOUT", "LLM_TEMPERATURE", "LLM_TOKEN_LIMIT"):
            assert var in help_run.stdout

        help_ui = subprocess.run(["bash", str(REPO_ROOT / "qwen-ui"), "--help"], capture_output=True, text=True, check=False)
        assert help_ui.returncode == 0
        assert "по умолчанию выключено" in help_ui.stdout
        assert "--require-apparmor" in help_ui.stdout

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "по умолчанию выключен" in readme
        assert "qwen-profiles" in readme
        assert "--require-apparmor" in readme
        assert "ollama" not in readme.lower()
        assert "11434" not in readme
        assert "LLM_NUM_CTX" not in readme
        assert "LLM_NUM_PREDICT" not in readme
        assert "AIMLAPI_API_KEY" in readme
        assert "OPENAI_API_KEY" in readme
        assert "169.254.0.0/16" in readme
        assert "необязательн" in readme.lower()
        assert "всегда требуют явного подтверждения пользователя, даже если включён режим" not in readme
        for removed_readme in (
            "--caido",
            "--caido-login",
            "--proxy",
            "caido.crt",
            "CAIDO_URL",
            "CAIDO_AUTH_HOME",
            "caido-check.py",
            "caido-mcp-server",
            "caido.patch",
            "Caido Replay",
            "qwen-state",
        ):
            assert removed_readme not in readme, f"README.md must not document {removed_readme}"

    def test_run_conditional_state_mounts_and_legacy_fallback_warning(self, tmp_path):
        """run mounts qwen-profiles for --login, tmpfs /state otherwise (never qwen-state), and warns on qwen-caido:1."""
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

        # 1. Default isolated mode: tmpfs /state (with noexec) only, no qwen-state, no qwen-profiles
        res_iso = subprocess.run(["bash", str(app_dir / "run"), "--check"], env=base_env, capture_output=True, text=True, check=False)
        assert res_iso.returncode == 0, res_iso.stderr
        logged_iso = docker_log.read_text(encoding="utf-8").splitlines()
        assert any(l.startswith("volume create --label qwen.ephemeral=1 qwen-ipc-") for l in logged_iso)
        client_iso = [l for l in logged_iso if "qwen-caido-client:1 --check" in l][-1]
        assert "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m" in client_iso
        assert "qwen-state:/state" not in client_iso
        assert "qwen-profiles:/state/profiles" not in client_iso
        assert "apparmor" in res_iso.stderr.lower()

        # 2. --login: initializes qwen-profiles with hardened chown helper + mounts tmpfs /state (noexec) + qwen-profiles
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
        assert any(
            "entrypoint chown" in l
            and "10001:10001 /state/profiles" in l
            and "--read-only" in l
            and "--network none" in l
            for l in logged_login
        )
        client_login = [l for l in logged_login if "qwen-caido-client:1 --login --check" in l][-1]
        assert "/state:rw,nosuid,nodev,noexec,mode=0700,uid=10001,gid=10001,size=64m" in client_login
        assert "qwen-profiles:/state/profiles" in client_login
        assert "qwen-state:/state" not in client_login

        # 3. Legacy qwen-caido:1 fallback emits warning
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

        # When AppArmor IS enabled & loaded (mock probe when profiles unreadable, or host profile present),
        # --require-apparmor succeeds and is stripped from forwarded container args:
        if not aa_profiles_readable or host_has_qwen_browser:
            docker_log.unlink()
            res_ok = subprocess.run(
                ["bash", str(app_dir / "run"), "--require-apparmor", "--login", "--check"],
                env={**base_env, "MOCK_AA_ENABLED": "1", "MOCK_AA_LOADED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_ok.returncode == 0, res_ok.stderr
            client_lines = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l and "--entrypoint true" not in l]
            assert client_lines and client_lines[-1].endswith("--login --check")
            assert "--require-apparmor" not in client_lines[-1]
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

        # Masked ACL (#effective:---) on 0600 SCOPE.md is rejected without silently running chmod a+r
        res_scope_masked = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "MOCK_ACL_MODE": "masked"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_scope_masked.returncode == 1
        assert "SCOPE.md должен быть читаем для UID 10001" in res_scope_masked.stderr
        assert (os.stat(app_dir / "SCOPE.md").st_mode & 0o004) == 0

        # Masked ACL (#effective:---) on 0600 QWEN_XAUTH is rejected (with readable SCOPE.md)
        os.chmod(app_dir / "SCOPE.md", 0o644)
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
        """browser-seccomp.json differs from seccomp.json ONLY by Chromium sandbox clone/unshare/chroot and shell-denied memfd_create/execveat."""
        def _expand_rules(profile: dict) -> set[str]:
            expanded: set[str] = set()
            for r in _iter_allowed_rules(profile):
                meta = {
                    "action": r.get("action"),
                    "args": r.get("args") or [],
                    "includes": r.get("includes") or {},
                    "excludes": r.get("excludes") or {},
                }
                for name in r.get("names", []):
                    expanded.add(json.dumps({"name": name, **meta}, sort_keys=True))
            return expanded

        base_rules = _expand_rules(_load_json(REPO_ROOT / "seccomp.json"))
        browser_rules = _expand_rules(_load_json(REPO_ROOT / "browser-seccomp.json"))
        added = [json.loads(s) for s in (browser_rules - base_rules)]
        removed = [json.loads(s) for s in (base_rules - browser_rules)]

        assert {r["name"] for r in added} == {
            "clone",
            "unshare",
            "chroot",
            "memfd_create",
            "execveat",
        }
        assert {r["name"] for r in removed} == {"chroot"}

        # Verify added clone and unshare rules disallow mount/ipc/uts/cgroup (and time on unshare) namespaces
        disallowed_clone_bits = 0x04000000 | 0x08000000 | 0x02000000 | 0x00020000
        disallowed_unshare_bits = disallowed_clone_bits | 0x00000080
        clone_rules = [r for r in added if r.get("name") == "clone"]
        unshare_rules = [r for r in added if r.get("name") == "unshare"]
        assert len(clone_rules) == 2
        assert len(unshare_rules) == 1
        for cr in clone_rules:
            assert any(
                arg.get("op") == "SCMP_CMP_MASKED_EQ"
                and (arg.get("value", 0) & disallowed_clone_bits) == disallowed_clone_bits
                and arg.get("valueTwo") == 0
                for arg in cr.get("args") or []
            ), f"clone rule must mask out NEWNS/NEWIPC/NEWUTS/NEWCGROUP: {cr}"
        assert any(
            arg.get("op") == "SCMP_CMP_MASKED_EQ"
            and arg.get("index") == 0
            and (arg.get("value", 0) & disallowed_unshare_bits) == disallowed_unshare_bits
            and arg.get("valueTwo") == 0
            for arg in unshare_rules[0].get("args") or []
        ), f"unshare rule must mask out NEWNS/NEWIPC/NEWUTS/NEWCGROUP/NEWTIME: {unshare_rules[0]}"

    @pytest.mark.skipif(
        _apparmor_parser_bin() is None,
        reason="apparmor_parser not available on host",
    )
    def test_apparmor_profile_syntax_valid(self):
        """AppArmor profiles compile cleanly under apparmor_parser -Q --skip-cache."""
        parser = _apparmor_parser_bin()
        assert parser is not None
        profiles = [REPO_ROOT / "qwen-browser-aa3.apparmor"]
        if Path("/etc/apparmor.d/abi/4.0").is_file():
            profiles.append(REPO_ROOT / "qwen-browser.apparmor")
        for profile in profiles:
            proc = subprocess.run(
                [parser, "-Q", "--skip-cache", str(profile)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"apparmor_parser failed for {profile.name}: {proc.stderr}"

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
        """run defaults to aimlapi, enforces CLI API key, allows --check/--rpc without key, and isolates provider keys."""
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
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY", "LLM_PROVIDER")
        }
        clean_env.update(
            {
                "PATH": f"{bin_dir}:/bin:/usr/bin",
                "DOCKER_LOG": str(docker_log),
            }
        )
        base_env = {
            **clean_env,
            "AIMLAPI_API_KEY": "sk-aiml-secret",
            "OPENAI_API_KEY": "sk-openai-secret",
        }

        # Default provider (aimlapi) forwards AIMLAPI_API_KEY and NOT OPENAI_API_KEY
        res_default = subprocess.run(
            ["bash", str(app_dir / "run"), "--network", "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_default.returncode == 0, res_default.stderr
        logged = docker_log.read_text(encoding="utf-8").splitlines()
        shell_cmd = [l for l in logged if " serve-shell" in l][-1]
        client_cmd = [l for l in logged if "qwen-caido-client:1" in l][-1]
        assert "--network bridge" in shell_cmd
        assert "-e AIMLAPI_API_KEY" in client_cmd
        assert "OPENAI_API_KEY" not in client_cmd

        # --provider openai forwards OPENAI_API_KEY and NOT AIMLAPI_API_KEY
        docker_log.unlink()
        res_openai = subprocess.run(
            ["bash", str(app_dir / "run"), "--provider", "openai", "--check"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_openai.returncode == 0, res_openai.stderr
        client_openai_cmd = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l][-1]
        assert "-e OPENAI_API_KEY" in client_openai_cmd
        assert "AIMLAPI_API_KEY" not in client_openai_cmd

        # Interactive CLI and --test fail fast (exit 2, no docker call) without active provider's API key
        docker_log.unlink()
        for cli_args, env_overrides, expected_key in (
            ([], {}, "AIMLAPI_API_KEY"),
            (["--test"], {"AIMLAPI_API_KEY": "   ", "OPENAI_API_KEY": "sk-openai-only"}, "AIMLAPI_API_KEY"),
            (["--provider", "openai"], {"AIMLAPI_API_KEY": "sk-aiml-only"}, "OPENAI_API_KEY"),
            (["--test"], {"LLM_PROVIDER": "openai", "OPENAI_API_KEY": ""}, "OPENAI_API_KEY"),
        ):
            res_missing_key = subprocess.run(
                ["bash", str(app_dir / "run"), *cli_args],
                env={**clean_env, **env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_missing_key.returncode == 2
            assert expected_key in res_missing_key.stderr
            assert not docker_log.exists()

        # Interactive CLI and --test succeed when active provider's API key is present
        for cli_args, env_overrides in (
            ([], {"AIMLAPI_API_KEY": "sk-aiml-secret"}),
            (["--test"], {"AIMLAPI_API_KEY": "sk-aiml-secret"}),
            (["--provider", "openai", "--test"], {"OPENAI_API_KEY": "sk-openai-secret"}),
        ):
            res_with_key = subprocess.run(
                ["bash", str(app_dir / "run"), *cli_args],
                env={**clean_env, **env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_with_key.returncode == 0, res_with_key.stderr

        # --check and --rpc work without any API key in env
        for exempt_args in (["--check"], ["--rpc"], ["--provider", "openai", "--rpc"]):
            res_exempt = subprocess.run(
                ["bash", str(app_dir / "run"), *exempt_args],
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_exempt.returncode == 0, f"{exempt_args} failed without API key: {res_exempt.stderr}"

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

    def test_start_serve_shell_and_flock_execution(self, tmp_path):
        """Execute start for serve-shell, client argument forwarding without cert/auth setup, and flock contention."""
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

        # 2. Remap container root paths (/state, /tmp/snapshots, /venv/bin/python, /app/client.py) into tmp_path
        sandbox_root = tmp_path / "rootfs"
        state_dir = sandbox_root / "state"
        snaps_dir = sandbox_root / "snapshots"
        stub_client = sandbox_root / "client.py"
        sandbox_root.mkdir()
        stub_client.write_text("# stub\n", encoding="utf-8")

        start_src = (REPO_ROOT / "start").read_text(encoding="utf-8")
        remapped = (
            start_src.replace("/state", str(state_dir))
            .replace("/tmp/snapshots", str(snaps_dir))
            .replace("/venv/bin/python", str(bin_dir / "mock_python"))
            .replace("/app/client.py", str(stub_client))
        )
        start_copy = tmp_path / "start_sandbox"
        start_copy.write_text(remapped, encoding="utf-8")
        os.chmod(start_copy, 0o755)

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
            "CLIENT_ENV_LOG": str(client_env_log),
        }

        res_ok = subprocess.run(["bash", str(start_copy), "--check"], env=start_env, capture_output=True, text=True, check=False)
        assert res_ok.returncode == 0, res_ok.stderr
        assert (state_dir / "profiles").is_dir()
        assert not (state_dir / "auth").exists()
        assert snaps_dir.is_dir()
        cenv = client_env_log.read_text(encoding="utf-8")
        assert "SSL=\n" in cenv
        assert "NODE=\n" in cenv
        assert f"ARGS={stub_client} --check" in cenv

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
        """CI enforces least privilege, concurrency, JSON/mypy checks, real deps, shellcheck, JS tests, and shell+client Docker builds."""
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        assert "permissions:\n  contents: read" in ci_text
        assert "concurrency:" in ci_text
        assert "cancel-in-progress: true" in ci_text
        assert "requirements-dev.txt" in ci_text or "requirements-shell.txt" in ci_text
        assert "ruff check" in ci_text
        assert "mypy --follow-imports=silent qwen_common.py" in ci_text
        assert "caido-check.py" not in ci_text
        assert "caido-mcp-server" not in ci_text
        assert "chromium --version >/dev/null" in ci_text
        assert "Xvnc" in ci_text
        assert "matchbox-window-manager" in ci_text
        assert "socat" in ci_text
        assert "-rs" in ci_text
        assert "jq empty seccomp.json browser-seccomp.json" in ci_text
        assert "shellcheck is required in CI" in ci_text
        assert "node is required in CI" in ci_text
        assert "npm run check" in ci_text
        assert "npm test" in ci_text
        assert "docker build --target shell" in ci_text
        assert "docker build --target client" in ci_text
        assert "type=gha" in ci_text
        assert "import shell, qwen_common, mcp, httpx" in ci_text
        for required_import in (
            "client",
            "qwen_common",
            "qwen_client.app",
            "qwen_client.assessment_tools",
            "qwen_client.tool_guardrails",
            "qwen_client.rpc_protocol",
            "qwen_client.redaction",
            "mcp",
            "httpx",
        ):
            assert required_import in ci_text
        assert "shell_helpers.sh" in ci_text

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

    def test_client_network_defaults_to_bridge_and_rewrites_loopback_urls(self, tmp_path):
        """run defaults client to bridge + host.docker.internal while keeping host opt-in and dropping CAIDO_URL."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        py_log = tmp_path / "py_net.log"
        mock_py = bin_dir / "python3"
        mock_py.write_text(
            "#!/usr/bin/env bash\n"
            "printf 'NET=%s\\nARGS=%s\\n' \"${QWEN_CLIENT_NETWORK:-}\" \"$*\" > \"$PY_LOG\"\n"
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

        # Invalid QWEN_CLIENT_NETWORK rejected early with exit 2 in both run and qwen-ui
        bad_run = subprocess.run(
            ["bash", str(app_dir / "run")],
            env={**base_env, "QWEN_CLIENT_NETWORK": "macvlan"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_run.returncode == 2
        assert not docker_log.exists()

        bad_ui = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build"],
            env={**base_env, "QWEN_CLIENT_NETWORK": "macvlan"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_ui.returncode == 2

        # Default bridge mode rewrites loopback URLs and --base-url to host.docker.internal without forwarding OLLAMA_URL/LLM_NUM_*/CAIDO_URL
        res_bridge = subprocess.run(
            [
                "bash",
                str(app_dir / "run"),
                "--provider",
                "openai",
                "--base-url",
                "http://127.0.0.1:4000/v1",
                "--check",
            ],
            env={
                **base_env,
                "OLLAMA_URL": "http://localhost.:11435",
                "LLM_NUM_CTX": "8192",
                "LLM_NUM_PREDICT": "1024",
                "CAIDO_URL": "http://[::1]:8081",
                "OPENAI_BASE_URL": "https://api.openai.com/v1",
                "LLM_BASE_URL": "http://127.0.0.1:5000",
                "LLM_TIMEOUT": "600",
                "LLM_READ_TIMEOUT": "900",
                "LLM_TEMPERATURE": "0.6",
                "LLM_TOKEN_LIMIT": "16384",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bridge.returncode == 0, res_bridge.stderr
        client_cmd = [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l
        ][-1]
        assert "--network bridge" in client_cmd
        assert "--network host" not in client_cmd
        assert "--add-host=host.docker.internal:host-gateway" in client_cmd
        assert "OLLAMA_URL" not in client_cmd
        assert "LLM_NUM_CTX" not in client_cmd
        assert "LLM_NUM_PREDICT" not in client_cmd
        assert "CAIDO_URL" not in client_cmd
        assert "LLM_BASE_URL=http://host.docker.internal:5000" in client_cmd
        assert "--base-url http://host.docker.internal:4000/v1" in client_cmd
        assert "OPENAI_BASE_URL=http://host.docker.internal" not in client_cmd
        for tuning_var in (
            "LLM_HISTORY_LIMIT",
            "LLM_MAX_STEPS",
            "LLM_MAX_TOKENS",
            "LLM_TIMEOUT",
            "LLM_READ_TIMEOUT",
            "LLM_TEMPERATURE",
            "LLM_TOKEN_LIMIT",
        ):
            assert f"-e {tuning_var}" in client_cmd
        assert "host.docker.internal" in res_bridge.stderr

        # Explicit opt-in --host-network keeps --network host and strips flag from container/ui argv
        docker_log.unlink()
        res_host = subprocess.run(
            ["bash", str(app_dir / "run"), "--host-network", "--base-url=http://127.0.0.1:4000/v1", "--check"],
            env={
                **base_env,
                "LLM_TIMEOUT": "600",
                "LLM_READ_TIMEOUT": "900",
                "LLM_TEMPERATURE": "0.6",
                "LLM_TOKEN_LIMIT": "16384",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_host.returncode == 0, res_host.stderr
        host_cmd = [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l
        ][-1]
        assert "--network host" in host_cmd
        assert "--add-host=host.docker.internal:host-gateway" not in host_cmd
        assert "--host-network" not in host_cmd
        assert "OLLAMA_URL" not in host_cmd
        assert "LLM_NUM_CTX" not in host_cmd
        assert "LLM_NUM_PREDICT" not in host_cmd
        assert "--base-url=http://127.0.0.1:4000/v1" in host_cmd
        for tuning_var in (
            "LLM_HISTORY_LIMIT",
            "LLM_MAX_STEPS",
            "LLM_MAX_TOKENS",
            "LLM_TIMEOUT",
            "LLM_READ_TIMEOUT",
            "LLM_TEMPERATURE",
            "LLM_TOKEN_LIMIT",
        ):
            assert f"-e {tuning_var}" in host_cmd
        assert "--network host" in res_host.stderr

        # qwen-ui --host-network exports QWEN_CLIENT_NETWORK=host without forwarding flag to ui_server.py
        res_ui_host = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build", "--host-network", "--port", "0"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ui_host.returncode == 0, res_ui_host.stderr
        py_out = py_log.read_text(encoding="utf-8")
        assert "NET=host" in py_out
        assert "--host-network" not in py_out

    def test_wave2_launcher_hardening_x11_apparmor_complain_and_scope_symlink(self, tmp_path):
        """Verify X11 socket skips :z + warns, symlink SCOPE.md rejected, empty --model/--base-url rejected, AppArmor complain excluded, and ::ffff:127.0.0.1 rewritten."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  if [[ -n \"${MOCK_SELINUX:-}\" ]]; then echo '[\"name=selinux\",\"name=seccomp,profile=builtin\"]';\n"
            "  elif [[ -n \"${MOCK_AA_ENABLED:-}\" ]]; then echo '[\"name=apparmor\",\"name=seccomp,profile=builtin\"]';\n"
            "  else echo '[\"name=seccomp,profile=builtin\"]'; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"$*\" == *\"apparmor=qwen-browser --entrypoint true\"* ]]; then exit 1; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        (app_dir / "run-aa").write_text((REPO_ROOT / "run-aa").read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(app_dir / "run-aa", 0o755)
        (app_dir / "qwen-browser-aa3.apparmor").write_text(
            (REPO_ROOT / "qwen-browser-aa3.apparmor").read_text(encoding="utf-8"), encoding="utf-8"
        )

        # Mock aa-status reporting qwen-browser in complain mode only
        mock_aa = bin_dir / "aa-status"
        mock_aa.write_text(
            "#!/usr/bin/env bash\n"
            "printf '1 profiles are in enforce mode.\\n   /usr/bin/other\\n1 profiles are in complain mode.\\n   qwen-browser\\n'\n",
            encoding="utf-8",
        )
        os.chmod(mock_aa, 0o755)

        mock_py = bin_dir / "python3"
        mock_py.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        os.chmod(mock_py, 0o755)

        docker_log = tmp_path / "docker.log"
        base_env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin", "DOCKER_LOG": str(docker_log)}

        # Empty --model / --base-url rejected in run
        for bad in (["--model", ""], ["--base-url="], ["--model="]):
            r_bad = subprocess.run(["bash", str(app_dir / "run"), *bad], env=base_env, capture_output=True, text=True, check=False)
            assert r_bad.returncode == 2

        # IPv4-mapped IPv6 loopback ::ffff:127.0.0.1 rewritten to host.docker.internal
        r_v6m = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "LLM_BASE_URL": "http://[::ffff:127.0.0.1]:4000/v1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_v6m.returncode == 0, r_v6m.stderr
        assert "LLM_BASE_URL=http://host.docker.internal:4000/v1" in docker_log.read_text(encoding="utf-8")

        # Symlink SCOPE.md is rejected before running containers
        (app_dir / "SCOPE.md").unlink()
        (app_dir / "SCOPE.md").symlink_to(tmp_path / "nonexistent")
        r_sym = subprocess.run(["bash", str(app_dir / "run"), "--check"], env=base_env, capture_output=True, text=True, check=False)
        assert r_sym.returncode == 1
        assert "символической ссылкой" in r_sym.stderr
        (app_dir / "SCOPE.md").unlink()
        (app_dir / "SCOPE.md").write_text("# ok\n", encoding="utf-8")
        os.chmod(app_dir / "SCOPE.md", 0o644)

        # Verify run script mounts $x11_sock as :ro (never :z), checks UID 10001 ownership, and includes X11 hijack warning
        run_src = (REPO_ROOT / "run").read_text(encoding="utf-8")
        assert '"$x11_sock:$x11_sock:ro"' in run_src
        assert '"$x11_sock:$x11_sock:$ro_opt"' not in run_src
        assert "Xephyr" in run_src
        assert "is_uid_mode_readable" in run_src

        # If /sys/kernel/security/apparmor/profiles is unreadable (or doesn't enforce qwen-browser),
        # complain-only aa-status + sec_mode=apparmor / run-aa fail closed in both run and qwen-ui
        aa_profiles = Path("/sys/kernel/security/apparmor/profiles")
        host_enforcing = False
        try:
            for line in aa_profiles.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip().startswith("qwen-browser") and "(complain)" not in line:
                    host_enforcing = True
        except OSError:
            pass
        if not host_enforcing:
            r_aa = subprocess.run(
                ["bash", str(app_dir / "run-aa"), "--check"],
                env={**base_env, "MOCK_AA_ENABLED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert r_aa.returncode == 1
            assert "qwen-browser" in r_aa.stderr

            r_ui_aa = subprocess.run(
                ["bash", str(app_dir / "qwen-ui"), "--no-build", "--security", "apparmor", "--port", "0"],
                env={**base_env, "MOCK_AA_ENABLED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert r_ui_aa.returncode == 1
            assert "qwen-browser" in r_ui_aa.stderr

    def test_qwen_ui_stage_targeted_rebuild_custom_images_and_provider_case(self, tmp_path):
        """qwen-ui honors QWEN_SHELL_IMAGE/QWEN_CLIENT_IMAGE, rebuilds only stale stage, and watches qwen_client recursively."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" && \"${3:-}\" == \"-f\" ]]; then\n"
            "  img=\"${5:-}\"\n"
            "  if [[ \"$img\" == \"custom-shell:2\" || \"$img\" == \"custom-client:2\" ]]; then\n"
            "    echo \"${MOCK_IMG_TS:-2026-01-01T00:00:00Z}\"\n"
            "    exit 0\n"
            "  fi\n"
            "  exit 1\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  img=\"${3:-}\"\n"
            "  [[ \"$img\" == \"custom-shell:2\" || \"$img\" == \"custom-client:2\" ]] && exit 0\n"
            "  exit 1\n"
            "fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        for f in ("Dockerfile", "requirements-shell.txt", "requirements.txt", "qwen_common.py", "client.py", "shell.py", "start", "package.json"):
            p = app_dir / f
            p.write_text("# stub\n", encoding="utf-8")
            os.utime(p, (1700000000, 1700000000))
        sub = app_dir / "qwen_client" / "nested"
        sub.mkdir(parents=True)
        nested_py = sub / "extra.py"
        nested_py.write_text("# newer\n", encoding="utf-8")
        os.utime(nested_py, (1800000000, 1800000000))

        py_log = tmp_path / "py_ui.log"
        # Use real python3 for timestamp parsing, capture ui_server.py invocation
        real_py = shutil.which("python3") or "/usr/bin/python3"
        mock_py = bin_dir / "python3"
        mock_py.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"${1:-}\" == \"-c\" ]]; then exec " + real_py + " \"$@\"; fi\n"
            "printf '%s\\n' \"$*\" > \"$PY_LOG\"\n"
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
            "QWEN_SHELL_IMAGE": "custom-shell:2",
            "QWEN_CLIENT_IMAGE": "custom-client:2",
        }

        # Case-insensitive --provider works, invalid LLM_PROVIDER fails
        bad_env_prov = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build"],
            env={**base_env, "LLM_PROVIDER": "invalid"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_env_prov.returncode == 2

        # Newer nested qwen_client file rebuilds ONLY custom-client:2 (not custom-shell:2)
        res_client_only = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--provider", "OpenAI", "--port", "0"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_client_only.returncode == 0, res_client_only.stderr
        builds = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")]
        assert len(builds) == 1
        assert "--target client -t custom-client:2 ." in builds[0]
        assert "--provider openai" in py_log.read_text(encoding="utf-8")

        # Unparseable image timestamp warns and triggers rebuild instead of silent echo 0
        docker_log.unlink()
        os.utime(nested_py, (1700000000, 1700000000))
        res_bad_ts = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--port", "0"],
            env={**base_env, "MOCK_IMG_TS": "not-a-timestamp"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bad_ts.returncode == 0, res_bad_ts.stderr
        assert "не удалось разобрать время сборки" in res_bad_ts.stderr
        builds2 = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")]
        assert len(builds2) == 2

    def test_assessment_rpc_no_secret_env_in_docker_cmd_and_cancel_auth_boundary(
        self, tmp_path, monkeypatch
    ):
        import threading
        import httpx
        from qwen_ui_server import AppController, CLIENT_IMAGE_NAME, create_http_server
        from qwen_ui_server.docker_ops import build_child_env, build_client_container_cmd

        monkeypatch.setenv("QWEN_ASSESSMENT_TOKEN", "do-not-pass-into-docker")
        monkeypatch.setenv("QWEN_ASSESSMENT_PORT", "8765")
        cmd = build_client_container_cmd(
            base_dir=REPO_ROOT,
            scope_path=tmp_path / "SCOPE.md",
            client_name="sec-client",
            ipc_vol="sec-ipc",
            flags={"provider": "aimlapi", "security": "seccomp"},
            apparmor_loaded=False,
            apparmor_enabled=False,
            selinux_enforcing=False,
            client_image=CLIENT_IMAGE_NAME,
            enable_assessment_tool=True,
        )
        assert "QWEN_ASSESSMENT_RPC=1" in cmd
        assert "QWEN_ASSESSMENT_TOKEN" not in cmd
        assert "QWEN_ASSESSMENT_PORT" not in cmd
        assert not any("/ca.crt" in part for part in cmd)
        assert "qwen-state:/state" not in cmd
        child_env = build_child_env(
            provider="aimlapi",
            model="",
            base_url="",
            api_key_override=None,
        )
        assert "QWEN_ASSESSMENT_TOKEN" not in child_env
        assert "QWEN_ASSESSMENT_PORT" not in child_env

        ctrl = AppController(base_dir=tmp_path, token="ui-sec-tok")
        srv = create_http_server(ctrl, 0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{ctrl.port}"
        try:
            with httpx.Client(trust_env=False) as client:
                assert client.post(f"{base}/api/assessment/cancel", json={}).status_code == 403
                assert (
                    client.post(
                        f"{base}/api/assessment/cancel",
                        json={},
                        headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                    ).status_code
                    == 403
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/cancel",
                        json={},
                        headers={
                            "X-Qwen-Token": ctrl.token,
                            "Origin": "https://evil.example",
                        },
                    ).status_code
                    == 403
                )
                r_ok = client.post(
                    f"{base}/api/assessment/cancel",
                    json={},
                    headers={"X-Qwen-Token": ctrl.token},
                )
                assert r_ok.status_code == 200
                assert r_ok.json() == {"ok": True, "cancelling": False}
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)
            ctrl.shutdown()

    def test_p1_catalog_and_openapi_parse_auth_and_ssrf_boundaries(self, tmp_path):
        import threading
        import httpx
        from qwen_ui_server import AppController, create_http_server

        ctrl = AppController(base_dir=tmp_path, token="ui-sec-tok")
        ctrl.web_dir = REPO_ROOT / "web"
        ctrl.scope_path.write_text(
            "## Разрешённые цели\n- https://app.example.com/\n", encoding="utf-8"
        )
        srv = create_http_server(ctrl, 0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{ctrl.port}"
        try:
            with httpx.Client(trust_env=False) as client:
                # Catalog endpoint rejects unauthenticated, query-token, assessment-token, and cross-origin
                assert client.get(f"{base}/api/assessment/catalog").status_code == 403
                assert (
                    client.get(
                        f"{base}/api/assessment/catalog?token={ctrl.token}"
                    ).status_code
                    == 403
                )
                assert (
                    client.get(
                        f"{base}/api/assessment/catalog",
                        headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                    ).status_code
                    == 403
                )
                assert (
                    client.get(
                        f"{base}/api/assessment/catalog",
                        headers={
                            "X-Qwen-Token": ctrl.token,
                            "Origin": "https://evil.example",
                        },
                    ).status_code
                    == 403
                )

                # OpenAPI parse rejects container capability token, cookie-without-CSRF, cross-origin
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": "{}"},
                        headers={"X-Qwen-Assessment-Token": ctrl._assessment_tool_token},
                    ).status_code
                    == 403
                )
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": "{}"},
                        headers={
                            "X-Qwen-Token": ctrl.token,
                            "Origin": "https://evil.example",
                        },
                    ).status_code
                    == 403
                )
                assert client.get(f"{base}/?token={ctrl.token}").status_code == 200
                assert (
                    client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_text": "{}"},
                        headers={"Origin": base},
                    ).status_code
                    == 403
                )
                assert (
                    client.get(
                        f"{base}/api/assessment/catalog",
                        headers={"Sec-Fetch-Site": "cross-site"},
                    ).status_code
                    == 403
                )

                # Metadata/private spec_url blocked by optional scope allowlist & SSRF guard
                for bad_url in (
                    "http://169.254.169.254/latest/meta-data/",
                    "http://10.0.0.1/openapi.json",
                    "https://evil.example/openapi.json",
                ):
                    r_ssrf = client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_url": bad_url},
                        headers={"X-Qwen-Token": ctrl.token, "Origin": base},
                    )
                    assert r_ssrf.status_code == 400

                # With default fresh-install SCOPE.md.example (commented optional targets), metadata/link-local SSRF stays blocked
                ctrl.scope_path.write_text(
                    (REPO_ROOT / "SCOPE.md.example").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                for meta_url in (
                    "http://169.254.169.254/latest/meta-data/",
                    "http://100.100.100.200/latest/meta-data/",
                    "http://0.0.0.0/openapi.json",
                    "http://[fe80::1]/openapi.json",
                ):
                    r_meta = client.post(
                        f"{base}/api/assessment/openapi-parse",
                        json={"spec_url": meta_url},
                        headers={"X-Qwen-Token": ctrl.token, "Origin": base},
                    )
                    assert r_meta.status_code == 400
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)
            ctrl.shutdown()


class TestWave1InfraLifecycleAndBridgeHelpers:
    """Tests for Dockerfile shell HOME, start UDS/fallback, and run resource/env/UDS forwarding."""

    def test_dockerfile_shell_home_and_start_fallback_and_uds(self, tmp_path):
        df_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        shell_stage = df_text.split("FROM base AS shell", 1)[1].split("FROM base AS client", 1)[0]
        assert "ENV HOME=/data/.home" in shell_stage
        assert "rm -rf /tmp/home/.npm" in df_text

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        socat_log = tmp_path / "socat.log"
        mock_socat = bin_dir / "socat"
        mock_socat.write_text(
            "#!/usr/bin/env bash\n"
            "printf 'HOME=%s ARGS=%s\\n' \"$HOME\" \"$*\" > \"$SOCAT_LOG\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_socat, 0o755)

        # Unwritable HOME path in serve-shell triggers safe /tmp/home fallback (remapped via start copy)
        ro_parent = tmp_path / "ro_parent"
        ro_parent.mkdir()
        os.chmod(ro_parent, 0o555)
        fallback_home = tmp_path / "fallback_tmp_home"
        start_remapped = tmp_path / "start_fallback"
        start_src = (REPO_ROOT / "start").read_text(encoding="utf-8").replace(
            'export HOME="/tmp/home"', f'export HOME="{fallback_home}"'
        )
        start_remapped.write_text(start_src, encoding="utf-8")
        os.chmod(start_remapped, 0o755)
        try:
            res_fb = subprocess.run(
                ["bash", str(start_remapped), "serve-shell"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:/bin:/usr/bin",
                    "HOME": str(ro_parent / ".home"),
                    "SOCAT_LOG": str(socat_log),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_fb.returncode == 0, res_fb.stderr
            assert f"HOME={fallback_home}" in socat_log.read_text(encoding="utf-8")
            assert fallback_home.is_dir()
        finally:
            os.chmod(ro_parent, 0o755)

        sandbox_root = tmp_path / "sb"
        sandbox_root.mkdir()
        (sandbox_root / "client.py").write_text("# stub\n", encoding="utf-8")
        mock_py = bin_dir / "mock_py"
        mock_py.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        os.chmod(mock_py, 0o755)
        start_uds = tmp_path / "start_uds"
        start_uds.write_text(
            (REPO_ROOT / "start")
            .read_text(encoding="utf-8")
            .replace("/state", str(sandbox_root / "state"))
            .replace("/tmp/snapshots", str(sandbox_root / "snaps"))
            .replace("/venv/bin/python", str(mock_py))
            .replace("/app/client.py", str(sandbox_root / "client.py")),
            encoding="utf-8",
        )
        os.chmod(start_uds, 0o755)

        # start validates invalid QWEN_LLM_UDS_PORT cleanly
        res_bad_uds = subprocess.run(
            ["bash", str(start_uds), "--check"],
            env={
                **os.environ,
                "HOME": str(tmp_path / "h"),
                "QWEN_LLM_UDS_SOCKET": str(tmp_path / "missing.sock"),
                "QWEN_LLM_UDS_PORT": "99999",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bad_uds.returncode == 1
        assert "QWEN_LLM_UDS_PORT" in res_bad_uds.stderr

        # start starts real socat listener when valid Unix socket and port are provided
        if shutil.which("socat"):
            import signal as _signal
            import socket as _socket

            uds_sock_path = tmp_path / "host.sock"
            uds_srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            uds_srv.bind(str(uds_sock_path))
            uds_srv.listen(1)
            # Pick an ephemeral free TCP port
            probe_s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            probe_s.bind(("127.0.0.1", 0))
            free_port = probe_s.getsockname()[1]
            probe_s.close()

            proc = subprocess.Popen(
                ["bash", str(start_uds), "--check"],
                env={
                    **os.environ,
                    "PATH": f"{Path(shutil.which('socat')).parent}:/bin:/usr/bin",
                    "HOME": str(tmp_path / "uds_home"),
                    "QWEN_LLM_UDS_SOCKET": str(uds_sock_path),
                    "QWEN_LLM_UDS_PORT": str(free_port),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                rc = proc.wait(timeout=5)
                try:
                    os.killpg(proc.pid, _signal.SIGTERM)
                except OSError:
                    pass
                out_txt, stderr_txt = proc.communicate(timeout=2)
                _ = out_txt
                assert rc == 0, stderr_txt
            finally:
                try:
                    os.killpg(proc.pid, _signal.SIGTERM)
                except OSError:
                    pass
                uds_srv.close()

    def test_run_forwards_memory_swap_shell_client_vars_ssl_cert_and_opt_in_uds(
        self, tmp_path
    ):
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        docker_log = tmp_path / "docker.log"
        ca_file = tmp_path / "ca.pem"
        ca_file.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
        os.chmod(ca_file, 0o644)

        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
        }
        res = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={
                **base_env,
                "QWEN_SHELL_MEMORY": "3g",
                "QWEN_CLIENT_MEMORY": "6g",
                "QWEN_CLIENT_MEMORY_SWAP": "8g",
                "SSL_CERT_FILE": str(ca_file),
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        logged = docker_log.read_text(encoding="utf-8").splitlines()
        shell_cmd = [l for l in logged if " serve-shell" in l][-1]
        client_cmd = [l for l in logged if "qwen-caido-client:1" in l][-1]

        assert "--rm" in shell_cmd
        assert "--memory 3g --memory-swap 3g --cpus 2" in shell_cmd
        for svar in (
            "QWEN_SHELL_TIMEOUT",
            "QWEN_SHELL_MAX_OUTPUT_BYTES",
            "QWEN_SHELL_RLIMIT_AS",
            "QWEN_SHELL_RLIMIT_FSIZE",
            "QWEN_SHELL_RLIMIT_NOFILE",
            "QWEN_SHELL_RLIMIT_NPROC",
        ):
            assert f"-e {svar}" in shell_cmd

        assert "--memory 6g --memory-swap 8g --cpus 2" in client_cmd
        for cvar in (
            "QWEN_TOOL_CALL_TIMEOUT",
            "QWEN_TOOL_OUTPUT_MAX_CHARS",
            "QWEN_MAX_ASSESSMENT_RUNS",
            "QWEN_ASSESSMENT_RPC_TIMEOUT",
        ):
            assert f"-e {cvar}" in client_cmd
        assert f"{ca_file.resolve()}:/etc/ssl/certs/qwen-custom-ca.pem:ro" in client_cmd
        assert "SSL_CERT_FILE=/etc/ssl/certs/qwen-custom-ca.pem" in client_cmd

        # Opt-in QWEN_LOCAL_LLM_UDS=1 keeps 127.0.0.1 instead of host.docker.internal and cleans up UDS dir
        if shutil.which("socat"):
            docker_log.unlink()
            uds_tmp = tmp_path / "uds_tmp"
            uds_tmp.mkdir()
            res_uds = subprocess.run(
                [
                    "bash",
                    str(app_dir / "run"),
                    "--provider",
                    "openai",
                    "--base-url",
                    "http://localhost:11434/v1",
                    "--check",
                ],
                env={
                    **base_env,
                    "PATH": f"{bin_dir}:{Path(shutil.which('socat')).parent}:/bin:/usr/bin",
                    "TMPDIR": str(uds_tmp),
                    "QWEN_LOCAL_LLM_UDS": "1",
                    "LLM_BASE_URL": "http://127.0.0.1:11434/v1",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_uds.returncode == 0, res_uds.stderr
            uds_client = [
                l
                for l in docker_log.read_text(encoding="utf-8").splitlines()
                if "qwen-caido-client:1" in l
            ][-1]
            assert "LLM_BASE_URL=http://127.0.0.1:11434/v1" in uds_client
            assert "--base-url http://127.0.0.1:11434/v1" in uds_client
            assert "host.docker.internal:11434" not in uds_client
            assert "QWEN_LLM_UDS_SOCKET=/llm-uds/llm.sock" in uds_client
            assert "QWEN_LLM_UDS_PORT=11434" in uds_client
            assert list(uds_tmp.iterdir()) == []

        # Unreadable 0600 SSL_CERT_FILE is rejected before container start
        if os.geteuid() != 0:
            ca_priv = tmp_path / "ca-priv.pem"
            ca_priv.write_text("SECRET\n", encoding="utf-8")
            os.chmod(ca_priv, 0o600)
            res_priv_ssl = subprocess.run(
                ["bash", str(app_dir / "run"), "--check"],
                env={**base_env, "SSL_CERT_FILE": str(ca_priv)},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_priv_ssl.returncode == 1
            assert "SSL_CERT_FILE" in res_priv_ssl.stderr

    def test_wave1_dockerfile_chromium_policies_qwen_ui_bash32_and_run_security_env(
        self, tmp_path
    ):
        """Dockerfile sets Chromium URLBlocklist/WebRTC/DoH policies, qwen-ui avoids mapfile, and run forwards QWEN_SECURITY."""
        import json as _json
        import re as _re

        dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        m_policy = _re.search(
            r"printf '([^']+)' > /etc/chromium/policies/managed/qwen\.json",
            dockerfile_text,
        )
        assert m_policy is not None
        policy_json = _json.loads(m_policy.group(1).replace("\\n", ""))
        assert set(policy_json["URLBlocklist"]) >= {
            "file://*",
            "view-source:*",
            "chrome://*",
            "devtools://*",
        }
        assert policy_json["WebRtcIPHandling"] == "disable_non_proxied_udp"
        assert policy_json["DnsOverHttpsMode"] == "off"

        # qwen-ui uses Bash 3.2-compatible read loop instead of Bash 4+ mapfile/readarray
        qwen_ui_text = (REPO_ROOT / "qwen-ui").read_text(encoding="utf-8")
        assert "mapfile" not in qwen_ui_text
        assert "readarray" not in qwen_ui_text
        (tmp_path / "qwen_client").mkdir()
        (tmp_path / "qwen_client" / "a b.py").write_text("", encoding="utf-8")
        (tmp_path / "qwen_client" / "__pycache__").mkdir()
        (tmp_path / "qwen_client" / "__pycache__" / "x.pyc").write_text("", encoding="utf-8")
        loop_res = subprocess.run(
            [
                "bash",
                "-c",
                "cd \"$1\" && qwen_client_files=() && "
                "while IFS= read -r _f; do qwen_client_files+=(\"$_f\"); done "
                "< <(find qwen_client -type f ! -path '*/__pycache__/*' ! -name '*.py[cod]' 2>/dev/null | sort) && "
                "printf '%s\\n' \"${qwen_client_files[@]}\"",
                "_",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert loop_res.returncode == 0, loop_res.stderr
        assert loop_res.stdout.splitlines() == ["qwen_client/a b.py"]

        # run passes effective QWEN_SECURITY into client container (including seccomp fallback)
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        docker_log = tmp_path / "docker.log"
        base_env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin", "DOCKER_LOG": str(docker_log)}

        res_sec = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "QWEN_SECURITY": "seccomp"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_sec.returncode == 0, res_sec.stderr
        client_sec = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l][-1]
        assert "QWEN_SECURITY=seccomp" in client_sec

        # Auto mode with missing browser-seccomp.json falls back to seccomp.json and sets QWEN_SECURITY=seccomp
        (app_dir / "browser-seccomp.json").unlink()
        res_fb = subprocess.run(
            ["bash", str(app_dir / "run"), "--check"],
            env={**base_env, "QWEN_SECURITY": "auto"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_fb.returncode == 0, res_fb.stderr
        client_fb = [l for l in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in l][-1]
        assert "QWEN_SECURITY=seccomp" in client_fb

        # qwen-ui: kernel.unprivileged_userns_clone=0 warns accurately on auto seccomp fallback without aborting
        ui_dir = tmp_path / "ui_test"
        ui_dir.mkdir()
        fake_userns = ui_dir / "unprivileged_userns_clone"
        fake_userns.write_text("0\n", encoding="utf-8")
        for helper in ("shell_helpers.sh", "seccomp.json", "browser-seccomp.json"):
            src = REPO_ROOT / helper
            if src.exists():
                (ui_dir / helper).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        (ui_dir / "ui_server.py").write_text("import sys; print('UI_STARTED', *sys.argv[1:])\n", encoding="utf-8")
        ui_copy = ui_dir / "qwen-ui"
        ui_copy.write_text(
            qwen_ui_text.replace("/proc/sys/kernel/unprivileged_userns_clone", str(fake_userns)),
            encoding="utf-8",
        )
        ui_env = {**base_env, "PATH": f"{bin_dir}:/bin:/usr/bin"}
        res_ui_auto = subprocess.run(
            ["bash", str(ui_copy), "--no-build", "--port", "0"],
            env=ui_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ui_auto.returncode == 0, res_ui_auto.stderr
        assert "UI_STARTED" in res_ui_auto.stdout
        assert "seccomp.json" in res_ui_auto.stderr and "--no-sandbox" in res_ui_auto.stderr

        res_ui_aa = subprocess.run(
            ["bash", str(ui_copy), "--no-build", "--security", "apparmor", "--port", "0"],
            env=ui_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ui_aa.returncode == 1
        assert "kernel.unprivileged_userns_clone=0" in res_ui_aa.stderr

    def test_wave2_run_loopback_empty_api_key_and_qwen_ui_aa_loaded_order(self, tmp_path):
        """run allows empty API key only for loopback base_url, and qwen-ui checks aa_loaded before userns fallback."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then\n"
            "  if [[ \"${MOCK_AA_ENABLED:-0}\" == \"1\" ]]; then echo '[\"name=apparmor\",\"name=seccomp\"]'; else echo '[\"name=seccomp,profile=builtin\"]'; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        docker_log = tmp_path / "docker.log"
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("AIMLAPI_API_KEY", "OPENAI_API_KEY", "LLM_BASE_URL", "OPENAI_BASE_URL", "AIMLAPI_BASE_URL")
        }
        base_env = {**clean_env, "PATH": f"{bin_dir}:/bin:/usr/bin", "DOCKER_LOG": str(docker_log)}

        # Loopback --base-url or LLM_BASE_URL allows empty API key in run; remote base_url fails exit 2
        res_ok_flag = subprocess.run(
            ["bash", str(app_dir / "run"), "--provider", "openai", "--base-url", "http://127.0.0.1:11434/v1"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ok_flag.returncode == 0, res_ok_flag.stderr

        res_ok_env = subprocess.run(
            ["bash", str(app_dir / "run"), "--provider", "openai"],
            env={**base_env, "LLM_BASE_URL": "http://localhost:8000/v1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ok_env.returncode == 0, res_ok_env.stderr

        res_bad_remote = subprocess.run(
            ["bash", str(app_dir / "run"), "--provider", "openai", "--base-url", "https://remote.example/v1"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bad_remote.returncode == 2
        assert "OPENAI_API_KEY" in res_bad_remote.stderr

        # qwen-ui: aa_loaded=1 takes precedence over kernel.unprivileged_userns_clone=0 in auto mode
        ui_dir = tmp_path / "ui_order"
        ui_dir.mkdir()
        fake_userns = ui_dir / "unprivileged_userns_clone"
        fake_userns.write_text("0\n", encoding="utf-8")
        fake_aa_profiles = ui_dir / "aa_profiles"
        fake_aa_profiles.write_text("qwen-browser (enforce)\n", encoding="utf-8")
        for helper in ("seccomp.json", "browser-seccomp.json"):
            (ui_dir / helper).write_text((REPO_ROOT / helper).read_text(encoding="utf-8"), encoding="utf-8")
        (ui_dir / "shell_helpers.sh").write_text(
            (REPO_ROOT / "shell_helpers.sh")
            .read_text(encoding="utf-8")
            .replace("/sys/kernel/security/apparmor/profiles", str(fake_aa_profiles)),
            encoding="utf-8",
        )
        (ui_dir / "ui_server.py").write_text("import sys; print('UI_AA_ORDER_OK')\n", encoding="utf-8")
        ui_copy = ui_dir / "qwen-ui"
        ui_copy.write_text(
            (REPO_ROOT / "qwen-ui")
            .read_text(encoding="utf-8")
            .replace("/proc/sys/kernel/unprivileged_userns_clone", str(fake_userns)),
            encoding="utf-8",
        )
        res_aa_first = subprocess.run(
            ["bash", str(ui_copy), "--no-build", "--port", "0"],
            env={**base_env, "MOCK_AA_ENABLED": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        res_aa_first = subprocess.run(
            ["bash", str(ui_copy), "--no-build", "--port", "0"],
            env={**base_env, "MOCK_AA_ENABLED": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_aa_first.returncode == 0, res_aa_first.stderr
        assert "UI_AA_ORDER_OK" in res_aa_first.stdout
        assert "seccomp.json" not in res_aa_first.stderr

    def test_wave3_qwen_ui_cli_parity_and_client_watch_files(self, tmp_path):
        """qwen-ui supports every CLI flag accepted by qwen_ui_server.cli and CLIENT_WATCH_FILES covers qwen_client."""
        from qwen_ui_server import cli as ui_cli
        from qwen_ui_server.constants import CLIENT_WATCH_FILES

        # 1) CLIENT_WATCH_FILES must include all Python modules under qwen_client/
        qwen_client_py = sorted(
            p.relative_to(REPO_ROOT).as_posix()
            for p in (REPO_ROOT / "qwen_client").rglob("*.py")
            if "__pycache__" not in p.parts
        )
        assert qwen_client_py
        missing_watch = [p for p in qwen_client_py if p not in CLIENT_WATCH_FILES]
        assert not missing_watch, f"CLIENT_WATCH_FILES missing modules: {missing_watch}"

        # 2) Parity between qwen_ui_server.cli flags and qwen-ui help + forwarding
        parser = ui_cli.build_arg_parser()
        cli_long_flags = {
            opt
            for action in parser._actions
            for opt in action.option_strings
            if opt.startswith("--")
        }
        qwen_ui_text = (REPO_ROOT / "qwen-ui").read_text(encoding="utf-8")
        missing_flags = [f for f in sorted(cli_long_flags) if f not in qwen_ui_text]
        assert not missing_flags, f"qwen-ui missing CLI flags: {missing_flags}"

        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        (app_dir / "ui_server.py").write_text(
            "import json, sys; print('PARSED_ARGS=' + json.dumps(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        env = {**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin"}

        res = subprocess.run(
            [
                "bash",
                str(app_dir / "qwen-ui"),
                "--no-build",
                "--local-llm-uds",
                "--max-steps",
                "42",
                "--read-timeout",
                "90.5",
                "--max-tokens=2048",
                "--history-limit",
                "65536",
                "--token-limit=32768",
                "--temperature",
                "0.3",
                "--port",
                "0",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "PARSED_ARGS=" in res.stdout
        import json as _json

        forwarded = _json.loads(res.stdout.split("PARSED_ARGS=", 1)[1].splitlines()[0])
        assert "--local-llm-uds" in forwarded
        assert forwarded[forwarded.index("--max-steps") + 1] == "42"
        assert forwarded[forwarded.index("--read-timeout") + 1] == "90.5"
        assert "--max-tokens=2048" in forwarded
        assert forwarded[forwarded.index("--history-limit") + 1] == "65536"
        assert "--token-limit=32768" in forwarded
        assert forwarded[forwarded.index("--temperature") + 1] == "0.3"

    def test_wave3_run_security_flag_node_ca_uds_outer_dir_and_volume_prune(self, tmp_path):
        """run parses --security, forwards NODE_EXTRA_CA_CERTS, wraps UDS in 0700 outer dir, and prunes stale IPC volumes."""
        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"ls\" ]]; then printf 'qwen-ipc-999-100\\nqwen-ipc-active-100\\n'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"ps\" ]]; then\n"
            "  if [[ \"$*\" == *\"volume=qwen-ipc-active-100\"* ]]; then echo 'cid-alive'; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" ]]; then\n"
            "  for a in \"$@\"; do\n"
            "    if [[ \"$a\" == *\":/llm-uds\"* ]]; then\n"
            "      sdir=\"${a%%:/llm-uds*}\"\n"
            "      odir=\"$(dirname \"$sdir\")\"\n"
            "      printf 'OUTER=%s INNER=%s\\n' \"$(stat -c '%a' \"$odir\" 2>/dev/null || stat -f '%Lp' \"$odir\")\" \"$(stat -c '%a' \"$sdir\" 2>/dev/null || stat -f '%Lp' \"$sdir\")\" >> \"$UDS_AUDIT\"\n"
            "    fi\n"
            "  done\n"
            "  if [[ \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; fi\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        )
        # Force chmod fallback for UDS by shadowing setfacl with a no-op failing binary in mock bin_dir
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        fake_setfacl = bin_dir / "setfacl"
        fake_setfacl.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
        os.chmod(fake_setfacl, 0o755)
        fake_socat = bin_dir / "socat"
        fake_socat.write_text(
            "#!/usr/bin/env python3\n"
            "import os, socket, sys, time\n"
            "spec = sys.argv[1]\n"
            "sock_path = spec.split('UNIX-LISTEN:', 1)[1].split(',', 1)[0]\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sock_path)\n"
            "os.chmod(sock_path, 0o600)\n"
            "s.listen(1)\n"
            "time.sleep(5)\n",
            encoding="utf-8",
        )
        os.chmod(fake_socat, 0o755)

        docker_log = tmp_path / "docker.log"
        uds_audit = tmp_path / "uds_audit.log"
        ssl_ca = tmp_path / "custom-ca.pem"
        ssl_ca.write_text("-----BEGIN CERTIFICATE-----\nMII=\n-----END CERTIFICATE-----\n", encoding="utf-8")
        os.chmod(ssl_ca, 0o644)
        node_ca = tmp_path / "node-ca.pem"
        node_ca.write_text("-----BEGIN CERTIFICATE-----\nMII=\n-----END CERTIFICATE-----\n", encoding="utf-8")
        os.chmod(node_ca, 0o644)

        base_env = {
            **os.environ,
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "UDS_AUDIT": str(uds_audit),
        }

        # 1) --security seccomp + automatic NODE_EXTRA_CA_CERTS from SSL_CERT_FILE + stale volume prune
        res = subprocess.run(
            ["bash", str(app_dir / "run"), "--security", "seccomp", "--check"],
            env={**base_env, "SSL_CERT_FILE": str(ssl_ca)},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        log_lines = docker_log.read_text(encoding="utf-8").splitlines()
        assert "volume rm qwen-ipc-999-100" in log_lines
        assert "volume rm qwen-ipc-active-100" not in log_lines
        client_cmd = [l for l in log_lines if "qwen-caido-client:1" in l][-1]
        assert "QWEN_SECURITY=seccomp" in client_cmd
        assert "SSL_CERT_FILE=/etc/ssl/certs/qwen-custom-ca.pem" in client_cmd
        assert "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/qwen-custom-ca.pem" in client_cmd

        # 2) Explicit NODE_EXTRA_CA_CERTS + --security=seccomp + UDS 0700 outer dir
        docker_log.unlink()
        res_uds = subprocess.run(
            [
                "bash",
                str(app_dir / "run"),
                "--security=seccomp",
                "--provider",
                "openai",
                "--base-url",
                "http://127.0.0.1:8080/v1",
                "--check",
            ],
            env={
                **base_env,
                "SSL_CERT_FILE": str(ssl_ca),
                "NODE_EXTRA_CA_CERTS": str(node_ca),
                "QWEN_LOCAL_LLM_UDS": "1",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_uds.returncode == 0, res_uds.stderr
        uds_lines = docker_log.read_text(encoding="utf-8").splitlines()
        uds_client = [l for l in uds_lines if "qwen-caido-client:1" in l][-1]
        assert "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/qwen-node-extra-ca.pem" in uds_client
        assert "QWEN_LLM_UDS_SOCKET=/llm-uds/llm.sock" in uds_client
        audit_text = uds_audit.read_text(encoding="utf-8")
        assert "OUTER=700 INNER=711" in audit_text

        # 3) Invalid --security rejects cleanly with exit 2
        res_bad = subprocess.run(
            ["bash", str(app_dir / "run"), "--security", "bogus"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_bad.returncode == 2

    def test_wave4_start_strips_api_keys_for_uds_socat_and_checks_xvnc_after_wm(self, tmp_path):
        """Wave 4: start strips LLM keys from UDS socat and detects Xvnc dying during WM startup."""
        sandbox = tmp_path / "root"
        bin_dir = tmp_path / "bin"
        vnc_dir = sandbox / "vnc"
        x11_dir = sandbox / "x11"
        state_dir = sandbox / "state"
        snaps_dir = sandbox / "snaps"
        for d in (sandbox, bin_dir, vnc_dir, x11_dir):
            d.mkdir(parents=True, exist_ok=True)
        stub_client = sandbox / "client.py"
        stub_client.write_text("# stub\n", encoding="utf-8")

        uds_dir = sandbox / "llm-uds"
        uds_dir.mkdir(exist_ok=True)
        sock_path = uds_dir / "llm.sock"
        import socket as _sock

        srv = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)

        probe_port_sock = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        probe_port_sock.bind(("127.0.0.1", 0))
        uds_port = probe_port_sock.getsockname()[1]
        probe_port_sock.close()

        socat_env_log = tmp_path / "socat_env.log"
        xvnc_pid_file = tmp_path / "xvnc.pid"
        socat_pid_file = tmp_path / "socat.pid"
        wm_pid_file = tmp_path / "wm.pid"
        (bin_dir / "socat").write_text(
            "#!/usr/bin/env bash\n"
            f"echo $$ > {socat_pid_file}\n"
            f"env > {socat_env_log}\n"
            "exec >/dev/null 2>&1\n"
            f"exec python3 -c \"import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',{uds_port})); s.listen(1); time.sleep(5)\"\n",
            encoding="utf-8",
        )
        os.chmod(bin_dir / "socat", 0o755)
        (bin_dir / "Xvnc").write_text(
            "#!/usr/bin/env bash\n"
            f"echo $$ > {xvnc_pid_file}\n"
            f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{vnc_dir}/vnc.sock'); time.sleep(5)\" &\n"
            f"python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{x11_dir}/X99'); time.sleep(5)\" &\n"
            "wait\n",
            encoding="utf-8",
        )
        os.chmod(bin_dir / "Xvnc", 0o755)
        (bin_dir / "matchbox-window-manager").write_text(
            "#!/usr/bin/env bash\n"
            f"echo $$ > {wm_pid_file}\n"
            "exec >/dev/null 2>&1\n"
            f"if [[ -f {xvnc_pid_file} ]]; then kill -9 \"$(cat {xvnc_pid_file})\" 2>/dev/null || true; fi\n"
            "sleep 5\n",
            encoding="utf-8",
        )
        os.chmod(bin_dir / "matchbox-window-manager", 0o755)
        (bin_dir / "mock_python").write_text("#!/usr/bin/env bash\nprintf 'CLIENT_RAN\\n'\n", encoding="utf-8")
        os.chmod(bin_dir / "mock_python", 0o755)

        start_src = (REPO_ROOT / "start").read_text(encoding="utf-8")
        remapped = (
            start_src.replace("/state", str(state_dir))
            .replace("/tmp/snapshots", str(snaps_dir))
            .replace("/tmp/.X11-unix", str(x11_dir))
            .replace("/tmp/.X99-lock", str(sandbox / "X99-lock"))
            .replace("/tmp/xvnc.log", str(sandbox / "xvnc.log"))
            .replace("/tmp/matchbox.log", str(sandbox / "matchbox.log"))
            .replace("/vnc", str(vnc_dir))
            .replace("/venv/bin/python", str(bin_dir / "mock_python"))
            .replace("/app/client.py", str(stub_client))
        )
        start_copy = tmp_path / "start_wave4"
        start_copy.write_text(remapped, encoding="utf-8")
        os.chmod(start_copy, 0o755)

        try:
            # 1) UDS socat runs without leaking API keys while Xvnc early exit is caught before exec
            res = subprocess.run(
                ["bash", str(start_copy), "--rpc"],
                env={
                    **os.environ,
                    "PATH": f"{bin_dir}:/bin:/usr/bin",
                    "HOME": str(tmp_path / "home"),
                    "QWEN_LLM_UDS_SOCKET": str(sock_path),
                    "QWEN_LLM_UDS_PORT": str(uds_port),
                    "QWEN_VNC_SOCKET": f"{vnc_dir}/vnc.sock",
                    "AIMLAPI_API_KEY": "sk-top-secret-key",
                    "OPENAI_API_KEY": "sk-openai-secret",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 1
            assert "Xvnc" in res.stderr
            assert "CLIENT_RAN" not in res.stdout
            assert socat_env_log.is_file()
            env_txt = socat_env_log.read_text(encoding="utf-8")
            assert "sk-top-secret-key" not in env_txt
            assert "sk-openai-secret" not in env_txt
        finally:
            import signal as _sig

            for pfile in (xvnc_pid_file, socat_pid_file, wm_pid_file):
                if pfile.is_file():
                    try:
                        os.kill(int(pfile.read_text(encoding="utf-8").strip()), _sig.SIGKILL)
                    except OSError:
                        pass
            srv.close()

    def test_wave4_app_reconnect_timeout_prevents_lock_deadlock(self, monkeypatch):
        """app.py reconnect_for_tool does not hang indefinitely when stuck server shutdown times out."""
        import asyncio
        import types
        from tests.conftest import ensure_mcp_available

        ensure_mcp_available()
        import client
        from qwen_client import app as qapp

        monkeypatch.setenv("QWEN_VNC_SOCKET", "/tmp/fake-vnc.sock")
        monkeypatch.setattr(qapp, "prepare_ephemeral_profile", lambda *_a, **_kw: None)

        hang_aclose = {"enter_count": 0}

        class _HangingTransport:
            def __init__(self, label):
                self.label = label
                hang_aclose["enter_count"] += 1
                self.idx = hang_aclose["enter_count"]

            async def __aenter__(self):
                return (self.label, self.idx)

            async def __aexit__(self, *_a):
                # First Playwright session hangs forever during shutdown teardown; second closes cleanly
                if self.label == "Playwright" and self.idx <= 2:
                    await asyncio.sleep(30)
                return False

        class _FakeSession:
            def __init__(self, label, idx):
                self.label = label
                self.idx = idx

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_a):
                return False

            async def initialize(self):
                return None

            async def list_tools(self):
                if self.label == "Shell":
                    return types.SimpleNamespace(tools=[types.SimpleNamespace(name="bash", description="sh", inputSchema={})])
                return types.SimpleNamespace(tools=[types.SimpleNamespace(name="browser_snapshot", description="snap", inputSchema={})])

            async def call_tool(self, _name, _args):
                # Trigger reconnect once cleanly on first failure or run on second session
                return types.SimpleNamespace(isError=False, content=[types.SimpleNamespace(text=f"ok-session-{self.idx}")])

        monkeypatch.setattr(client, "stdio_client", lambda p: _HangingTransport("Shell" if p.command == "socat" else "Playwright"))
        monkeypatch.setattr(client, "ClientSession", _FakeSession)

        # Capture call_detailed & run reconnect twice quickly by lowering asyncio.wait_for timeout inside app closure?
        # Even cleaner: verify full main() exits promptly when a hanging transport times out cleanly.
        orig_wait_for = qapp.asyncio.wait_for

        async def fast_wait_for(aw, timeout=None):
            eff = min(float(timeout), 0.1) if timeout is not None and float(timeout) >= 5.0 else timeout
            return await orig_wait_for(aw, timeout=eff)

        monkeypatch.setattr(qapp.asyncio, "wait_for", fast_wait_for)

        async def fake_run_rpc(_cur, registry, _chat_fn, call_fn, **_kw):
            registry["browser_snapshot"] = (None, registry["browser_snapshot"][1])
            out, is_err = await call_fn("browser_snapshot", {})
            assert is_err is False and "ok-session-" in out

        monkeypatch.setattr(qapp, "_run_rpc", fake_run_rpc)
        monkeypatch.setattr(qapp, "_ORIG_RUN_RPC", object())

        rc = asyncio.run(asyncio.wait_for(qapp.main(client.build_parser().parse_args(["--rpc"])), timeout=2.0))
        assert rc == 0

    def test_wave5_ci_workflow_smoke_imports_and_chat_storage_matrix(self):
        """ci.yml covers all core qwen_client security/runtime modules and session_history tests."""
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for test_path in (
            "tests/test_chat_*.py",
            "tests/test_session_history_server.py",
            "tests/test_session_history_rpc.py",
        ):
            assert test_path in ci_text
        assert "httpx==" in ci_text
        for mod_name in (
            "qwen_client.app",
            "qwen_client.approval",
            "qwen_client.assessment_bounds",
            "qwen_client.assessment_public",
            "qwen_client.assessment_tools",
            "qwen_client.browser_proxy",
            "qwen_client.loop_guard",
            "qwen_client.mcp_tools",
            "qwen_client.providers",
            "qwen_client.raw_http_guard",
            "qwen_client.redaction",
            "qwen_client.rpc_protocol",
            "qwen_client.scope_policy",
            "qwen_client.ssrf_guard",
            "qwen_client.tool_guardrails",
        ):
            assert mod_name in ci_text

    def test_wave5_raw_http_guard_origin_form_exclusions_without_expected_origin(self):
        """raw_http_guard.validate_raw_http_request enforces Out-of-Scope on origin-form paths with expected_origin=None."""
        from qwen_client import raw_http_guard as qraw

        excl_scope = (
            "## Исключённые цели\n"
            "- https://app.example/logout\n"
            "- https://app.example/admin?action=delete\n"
        )
        # Matching Host + excluded path -> blocked
        err_logout = qraw.validate_raw_http_request(
            "assessment_run",
            "POST /logout HTTP/1.1\r\nHost: app.example\r\n\r\n",
            scope_text=excl_scope,
            expected_origin=None,
        )
        assert err_logout is not None and "исключён" in err_logout.lower()

        # Matching Host + excluded query -> blocked
        err_query = qraw.validate_raw_http_request(
            "assessment_run",
            "POST /admin?action=delete HTTP/1.1\r\nHost: app.example\r\n\r\n",
            scope_text=excl_scope,
            expected_origin=None,
        )
        assert err_query is not None and "исключён" in err_query.lower()

        # Matching Host + allowed path -> permitted
        assert (
            qraw.validate_raw_http_request(
                "assessment_run",
                "GET /dashboard HTTP/1.1\r\nHost: app.example\r\n\r\n",
                scope_text=excl_scope,
                expected_origin=None,
            )
            is None
        )

        # Non-matching Host + same path -> permitted; missing Host + excluded path -> blocked
        assert (
            qraw.validate_raw_http_request(
                "assessment_run",
                "POST /logout HTTP/1.1\r\nHost: other.example\r\n\r\n",
                scope_text=excl_scope,
                expected_origin=None,
            )
            is None
        )
        err_no_host = qraw.validate_raw_http_request(
            "assessment_run",
            "POST /logout HTTP/1.1\r\nX-Test: 1\r\n\r\n",
            scope_text=excl_scope,
            expected_origin=None,
        )
        assert err_no_host is not None and "исключён" in err_no_host.lower()

        # Malformed exclusion section fails closed even with expected_origin=None
        err_malformed = qraw.validate_raw_http_request(
            "assessment_run",
            "GET /anything HTTP/1.1\r\nHost: app.example\r\n\r\n",
            scope_text="## Out of Scope\n- bare-invalid-entry\n",
            expected_origin=None,
        )
        assert err_malformed is not None and "исключён" in err_malformed.lower()

    def test_wave6_seccomp_apparmor_hardening_and_restrict_userns_auto_fallback(self, tmp_path):
        """Wave 6: seccomp denies memfd_create/execveat, AppArmor profiles deny kernel leaks, and run --security auto falls back cleanly on restrict_userns=1."""
        sec = json.loads((REPO_ROOT / "seccomp.json").read_text(encoding="utf-8"))
        shell_allow = set(sec["syscalls"][0]["names"])
        assert "memfd_create" not in shell_allow
        assert "execveat" not in shell_allow

        bsec = json.loads((REPO_ROOT / "browser-seccomp.json").read_text(encoding="utf-8"))
        assert any("chroot" in entry.get("names", []) for entry in bsec["syscalls"])

        for profile_name in ("qwen-browser.apparmor", "qwen-browser-aa3.apparmor"):
            prof = (REPO_ROOT / profile_name).read_text(encoding="utf-8")
            for required in (
                "deny @{PROC}/kallsyms r,",
                "deny @{PROC}/keys r,",
                "deny @{PROC}/kmsg rwklx,",
                "deny /sys/kernel/debug/** rwklx,",
                "deny /sys/kernel/tracing/** rwklx,",
                "deny /dev/mem rwklx,",
            ):
                assert required in prof, (profile_name, required)

        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=apparmor\",\"name=seccomp\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then exit 0; fi\n"
            "if [[ \"${1:-}\" == \"volume\" && \"${2:-}\" == \"create\" ]]; then echo 'mock-ipc'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"${2:-}\" == \"-d\" ]]; then echo 'mock-cid'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"run\" && \"$*\" == *\"apparmor=qwen-browser --entrypoint true\"* ]]; then exit 1; fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        mock_aa = bin_dir / "aa-status"
        mock_aa.write_text("#!/usr/bin/env bash\nprintf '0 profiles are in enforce mode.\\n'\n", encoding="utf-8")
        os.chmod(mock_aa, 0o755)
        mock_py = bin_dir / "python3"
        mock_py.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        os.chmod(mock_py, 0o755)

        fake_restrict = tmp_path / "apparmor_restrict_unprivileged_userns"
        fake_restrict.write_text("1\n", encoding="utf-8")
        (app_dir / "shell_helpers.sh").write_text(
            (REPO_ROOT / "shell_helpers.sh")
            .read_text(encoding="utf-8")
            .replace(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                str(fake_restrict),
            )
            .replace("/sys/kernel/security/apparmor/profiles", str(tmp_path / "missing_profiles")),
            encoding="utf-8",
        )
        docker_log = tmp_path / "docker.log"
        res = subprocess.run(
            ["bash", str(app_dir / "run"), "--security", "auto", "--check"],
            env={**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin", "DOCKER_LOG": str(docker_log)},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        client_line = [
            ln for ln in docker_log.read_text(encoding="utf-8").splitlines() if "qwen-caido-client:1" in ln
        ][-1]
        assert "QWEN_SECURITY=seccomp" in client_line
        assert "apparmor=unconfined" not in client_line
        assert "apparmor_restrict_unprivileged_userns=1" in res.stderr

    def test_wave7_qwen_ui_restrict_userns_auto_fallback_warning(self, tmp_path):
        """qwen-ui --security auto matches run's seccomp.json --no-sandbox warning under restrict_userns=1."""
        docker_script = (
            "if [ \"$1\" = \"info\" ]; then\n"
            "    if echo \"$*\" | grep -q 'SecurityOptions'; then\n"
            "        printf '[\"name=apparmor\"]\\n'\n"
            "    fi\n"
            "    exit 0\n"
            "fi\n"
            "if [ \"$1\" = \"image\" ] && [ \"$2\" = \"inspect\" ]; then\n"
            "    exit 0\n"
            "fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        (app_dir / "ui_server.py").write_text("ui\n", encoding="utf-8")
        mock_aa = bin_dir / "aa-status"
        mock_aa.write_text(
            "#!/usr/bin/env bash\nprintf '0 profiles are in enforce mode.\\n'\n",
            encoding="utf-8",
        )
        os.chmod(mock_aa, 0o755)
        mock_py = bin_dir / "python3"
        mock_py.write_text("#!/usr/bin/env bash\nprintf 'UI_STARTED %s\\n' \"$*\"\n", encoding="utf-8")
        os.chmod(mock_py, 0o755)

        fake_restrict = tmp_path / "apparmor_restrict_unprivileged_userns"
        fake_restrict.write_text("1\n", encoding="utf-8")
        (app_dir / "shell_helpers.sh").write_text(
            (REPO_ROOT / "shell_helpers.sh")
            .read_text(encoding="utf-8")
            .replace(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                str(fake_restrict),
            )
            .replace(
                "/sys/kernel/security/apparmor/profiles",
                str(tmp_path / "missing_profiles"),
            ),
            encoding="utf-8",
        )
        res = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--no-build", "--security", "auto", "--port", "0"],
            env={**os.environ, "PATH": f"{bin_dir}:/bin:/usr/bin"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "UI_STARTED" in res.stdout
        assert "apparmor_restrict_unprivileged_userns=1" in res.stderr
        assert "seccomp.json" in res.stderr and "--no-sandbox" in res.stderr

    def test_wave8_qwen_ui_sha256_image_label_freshness_and_legacy_fallback(self, tmp_path):
        """qwen-ui checks qwen.watch_sha256 labels before falling back to mtime and stamps builds with SHA-256."""
        import hashlib

        docker_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' \"$*\" >> \"$DOCKER_LOG\"\n"
            "if [[ \"${1:-}\" == \"info\" ]]; then echo '[\"name=seccomp,profile=builtin\"]'; exit 0; fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" && \"${3:-}\" == \"-f\" ]]; then\n"
            "  fmt=\"${4:-}\"\n"
            "  img=\"${5:-}\"\n"
            "  if [[ \"$fmt\" == *\"qwen.watch_sha256\"* ]]; then\n"
            "    if [[ \"$img\" == \"qwen-caido-shell:1\" ]]; then printf '%s\\n' \"${MOCK_SHELL_LABEL:-}\"; exit 0; fi\n"
            "    if [[ \"$img\" == \"qwen-caido-client:1\" ]]; then printf '%s\\n' \"${MOCK_CLIENT_LABEL:-}\"; exit 0; fi\n"
            "    exit 1\n"
            "  fi\n"
            "  if [[ \"$img\" == \"qwen-caido-shell:1\" || \"$img\" == \"qwen-caido-client:1\" ]]; then\n"
            "    echo \"${MOCK_IMG_TS:-2025-01-01T00:00:00Z}\"\n"
            "    exit 0\n"
            "  fi\n"
            "  exit 1\n"
            "fi\n"
            "if [[ \"${1:-}\" == \"image\" && \"${2:-}\" == \"inspect\" ]]; then\n"
            "  img=\"${3:-}\"\n"
            "  [[ \"$img\" == \"qwen-caido-shell:1\" || \"$img\" == \"qwen-caido-client:1\" ]] && exit 0\n"
            "  exit 1\n"
            "fi\n"
            "exit 0\n"
        )
        app_dir, bin_dir = _setup_mock_launcher_env(tmp_path, docker_script=docker_script)
        (app_dir / "qwen_client").mkdir(exist_ok=True)
        (app_dir / "package.json").write_text("{}\n", encoding="utf-8")
        (app_dir / "requirements.txt").write_text("httpx==0.28.1\n", encoding="utf-8")
        (app_dir / "qwen_client" / "__init__.py").write_text("# init\n", encoding="utf-8")
        (app_dir / "qwen_client" / "app.py").write_text("# client v1\n", encoding="utf-8")
        (app_dir / "qwen_client" / "rpc_protocol.py").write_text("# rpc\n", encoding="utf-8")
        for rel in (
            "Dockerfile",
            "requirements-shell.txt",
            "qwen_common.py",
            "shell.py",
            "start",
            "client.py",
        ):
            (app_dir / rel).write_text(f"# {rel}\n", encoding="utf-8")

        shell_files = [
            "Dockerfile",
            "requirements-shell.txt",
            "qwen_common.py",
            "shell.py",
            "start",
        ]
        client_files = [
            "Dockerfile",
            "requirements-shell.txt",
            "requirements.txt",
            "qwen_common.py",
            "client.py",
            "start",
            "package.json",
            "qwen_client/__init__.py",
            "qwen_client/app.py",
            "qwen_client/rpc_protocol.py",
        ]

        def _expected_sha(files: list[str]) -> str:
            manifest = "".join(
                f"{hashlib.sha256((app_dir / rel).read_bytes()).hexdigest()} {rel}\n"
                for rel in files
                if (app_dir / rel).is_file()
            )
            return hashlib.sha256(manifest.encode("utf-8")).hexdigest()

        shell_sha = _expected_sha(shell_files)
        client_sha = _expected_sha(client_files)

        real_py = shutil.which("python3") or "/usr/bin/python3"
        mock_py = bin_dir / "python3"
        mock_py.write_text(
            "#!/usr/bin/env bash\n"
            f"if [[ \"${{1:-}}\" == \"-c\" ]]; then exec {real_py} \"$@\"; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(mock_py, 0o755)
        docker_log = tmp_path / "docker.log"
        base_env = {
            **os.environ,
            "LC_ALL": "en_US.UTF-8",
            "LANG": "en_US.UTF-8",
            "PATH": f"{bin_dir}:/bin:/usr/bin",
            "DOCKER_LOG": str(docker_log),
            "MOCK_IMG_TS": "2025-01-01T00:00:00Z",
        }

        # 1) Label match skips rebuild even when watched files have newer mtime than image.Created
        for rel in set(shell_files + client_files):
            os.utime(app_dir / rel, (1890000000, 1890000000))
        res_match = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--port", "0"],
            env={
                **base_env,
                "MOCK_SHELL_LABEL": shell_sha,
                "MOCK_CLIENT_LABEL": client_sha,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_match.returncode == 0, res_match.stderr
        builds_match = [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")
        ]
        assert builds_match == []

        # 2) Label mismatch rebuilds only client stage even when edited file mtime is backdated
        docker_log.unlink()
        edited = app_dir / "qwen_client" / "app.py"
        edited.write_text("# client v2\n", encoding="utf-8")
        new_client_sha = _expected_sha(client_files)
        assert new_client_sha != client_sha
        for rel in set(shell_files + client_files):
            os.utime(app_dir / rel, (1600000000, 1600000000))
        res_mismatch = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--port", "0"],
            env={
                **base_env,
                "MOCK_SHELL_LABEL": shell_sha,
                "MOCK_CLIENT_LABEL": client_sha,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_mismatch.returncode == 0, res_mismatch.stderr
        builds_mismatch = [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")
        ]
        assert len(builds_mismatch) == 1
        assert f"--label qwen.watch_sha256={new_client_sha} --target client" in builds_mismatch[0]

        # 3) Legacy unlabeled image falls back to mtime: old files skip, newer file rebuilds with label
        docker_log.unlink()
        res_legacy_clean = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--port", "0"],
            env={**base_env, "MOCK_SHELL_LABEL": "", "MOCK_CLIENT_LABEL": ""},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_legacy_clean.returncode == 0, res_legacy_clean.stderr
        assert [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")
        ] == []

        docker_log.unlink()
        os.utime(app_dir / "shell.py", (1890000000, 1890000000))
        res_legacy_stale = subprocess.run(
            ["bash", str(app_dir / "qwen-ui"), "--port", "0"],
            env={**base_env, "MOCK_SHELL_LABEL": "", "MOCK_CLIENT_LABEL": ""},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_legacy_stale.returncode == 0, res_legacy_stale.stderr
        builds_legacy = [
            l for l in docker_log.read_text(encoding="utf-8").splitlines() if l.startswith("build ")
        ]
        assert len(builds_legacy) == 1
        assert f"--label qwen.watch_sha256={shell_sha} --target shell" in builds_legacy[0]
