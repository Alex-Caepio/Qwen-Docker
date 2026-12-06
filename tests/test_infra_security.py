"""Tests for container security policies, shell scripts, Dockerfile, and repo config."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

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
        """package.json is valid JSON, named, and marked private."""
        data = _load_json(REPO_ROOT / "package.json")
        assert isinstance(data.get("name"), str) and data["name"].strip()
        assert data.get("private") is True
        assert "@playwright/mcp" in data.get("dependencies", {})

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
        """requirements.txt pins core deps and .dockerignore includes all build files."""
        reqs = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        for pkg in ("mcp==", "httpx==", "nodejs-wheel=="):
            assert pkg in reqs, f"Missing pinned {pkg} in requirements.txt"

        dockerignore = {
            line.strip()
            for line in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        for entry in ("!qwen_common.py", "!qwen_client", "!caido-check.py", "!requirements.txt", "!shell.py", "!start"):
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
