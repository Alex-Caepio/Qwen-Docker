"""Contract tests ensuring 'Защитный аудит' assessment assets & routes remain intact."""

from __future__ import annotations

from pathlib import Path
import re

from tests.conftest import REPO_ROOT


def test_assessment_files_exist():
    """All assessment standalone HTML/JS files exist in web/."""
    for name in ("assessment.html", "assessment.js", "assessment_checks.js"):
        path = REPO_ROOT / "web" / name
        assert path.is_file(), f"Missing preserved file: web/{name}"
        assert path.stat().st_size > 0


def test_index_html_preserves_open_assessment():
    """web/index.html preserves #open-assessment link pointing to /assessment."""
    html = (REPO_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'id="open-assessment"' in html
    assert 'href="/assessment"' in html


def test_styles_css_preserves_assessment_styles():
    """web/styles.css preserves .assessment-* CSS classes."""
    css = (REPO_ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    for cls in (".assessment-page", ".assessment-shell", ".assessment-grid", ".assessment-panel"):
        assert cls in css, f"Missing assessment CSS rule for {cls}"


def test_readme_preserves_assessment_section():
    """README.md preserves the 'Защитный аудит' documentation section."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Защитный аудит" in readme


def test_ui_server_preserves_assessment_routes():
    """ui_server or qwen_ui_server routes /assessment, /assessment.js, /assessment_checks.js."""
    candidates = [REPO_ROOT / "ui_server.py"]
    pkg_dir = REPO_ROOT / "qwen_ui_server"
    if pkg_dir.is_dir():
        candidates.extend(sorted(pkg_dir.glob("*.py")))
    combined = "\n".join(p.read_text(encoding="utf-8") for p in candidates if p.is_file())
    for route in ('"/assessment"', '"/assessment.js"', '"/assessment_checks.js"'):
        assert re.search(re.escape(route), combined), f"Route {route} missing from backend"
