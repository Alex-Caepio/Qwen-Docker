"""Contract tests ensuring 'Защитный аудит' assessment assets & routes remain intact."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re

from tests.conftest import REPO_ROOT


class _AssessmentHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.csp_metas: list[str] = []
        self.inline_styles: list[str] = []
        self.inline_handlers: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if "style" in attr_map:
            self.inline_styles.append(tag)
        for k in attr_map:
            if k.lower().startswith("on"):
                self.inline_handlers.append((tag, k))
        if tag.lower() == "meta" and (attr_map.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp_metas.append(attr_map.get("content") or "")


def test_assessment_files_exist():
    """All assessment standalone HTML/JS files exist in web/."""
    for name in ("assessment.html", "assessment.js", "assessment_checks.js", "assessment_exports.js"):
        path = REPO_ROOT / "web" / name
        assert path.is_file(), f"Missing preserved file: web/{name}"
        assert path.stat().st_size > 0


def test_assessment_html_csp_and_no_inline_handlers():
    """web/assessment.html enforces strict CSP parity and contains no inline handlers/styles."""
    html = (REPO_ROOT / "web" / "assessment.html").read_text(encoding="utf-8")
    inspector = _AssessmentHtmlInspector()
    inspector.feed(html)
    assert not inspector.inline_styles, f"Inline style= found on: {inspector.inline_styles}"
    assert not inspector.inline_handlers, f"Inline on*= handlers found: {inspector.inline_handlers}"
    assert inspector.csp_metas, "Missing <meta http-equiv='Content-Security-Policy'> in web/assessment.html"
    csp = inspector.csp_metas[0]
    for directive in (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    ):
        assert directive in csp, f"Missing {directive!r} in assessment.html CSP"
    assert '<script type="module" src="/assessment.js"></script>' in html
    for elem_id in (
        "assessment-theme-toggle",
        "assessment-auth-banner",
        "assessment-reauth-form",
        "assessment-reauth-token-input",
        "assessment-reauth-submit",
        "assessment-sync-message",
        "assessment-reset-draft",
        "assessment-rename-asset",
        "assessment-delete-asset",
        "assessment-severity-bar",
        "assessment-severity-filter",
        "assessment-owasp-filter",
        "assessment-source-filter",
        "assessment-status-filter",
        "assessment-scope-viewer",
        "assessment-scope-refresh",
        "assessment-scope-targets",
        "assessment-scope-mutations-wrap",
        "assessment-scope-mutations",
        "assessment-scope-private-wrap",
        "assessment-scope-raw",
        "assessment-credentials-panel",
        "assessment-profile-role",
        "assessment-profile-auth",
        "assessment-profile-cookie",
        "assessment-profile-save",
        "assessment-profile-apply-single",
        "assessment-profile-apply-owner",
        "assessment-profile-apply-other",
        "assessment-clear-secrets",
        "assessment-auto-clear-secrets",
        "assessment-openapi-panel",
        "assessment-openapi-spec",
        "assessment-openapi-file",
        "assessment-openapi-base-url",
        "assessment-openapi-parse",
        "assessment-openapi-endpoint",
        "assessment-openapi-fill-api",
        "assessment-openapi-fill-active",
        "assessment-openapi-fill-access",
        "assessment-access-method",
        "assessment-access-other-url",
        "assessment-access-body",
        "assessment-access-raw",
        "assessment-access-include-unauth",
        "assessment-access-delay",
        "assessment-api-method",
        "assessment-api-headers",
        "assessment-api-raw",
        "assessment-api-hints",
        "assessment-api-delay",
    ):
        assert f'id="{elem_id}"' in html, f"Missing #{elem_id} in web/assessment.html"
    for check_val in ("rate_limit", "ssrf_probe", "openapi_inventory"):
        assert f'value="{check_val}"' in html, f"Missing api-check {check_val!r} in web/assessment.html"
    assert "требуют точного URL в разделе «Разрешённые изменения»" not in html
    assert "Раздел «Разрешённые цели» в SCOPE.md необязателен" in html


def test_index_html_preserves_open_assessment():
    """web/index.html preserves #open-assessment link pointing to /assessment without token leakage."""
    html = (REPO_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'id="open-assessment"' in html
    assert 'href="/assessment"' in html
    assert 'href="/assessment?' not in html


def test_styles_css_preserves_assessment_styles():
    """web/styles/assessment.css preserves .assessment-* CSS classes and styles.css imports it."""
    entry_css = (REPO_ROOT / "web" / "styles.css").read_text(encoding="utf-8")
    assert "/styles/assessment.css" in entry_css
    css = (REPO_ROOT / "web" / "styles" / "assessment.css").read_text(encoding="utf-8")
    for cls in (
        ".assessment-page",
        ".assessment-shell",
        ".assessment-grid",
        ".assessment-panel",
        ".assessment-scope-columns",
        ".assessment-profile-grid",
        ".assessment-openapi-body",
        ".assessment-filter-controls",
        ".assessment-tag-strip",
        ".assessment-diag-details",
        ".assessment-cmp-table",
    ):
        assert cls in css, f"Missing assessment CSS rule for {cls}"


def test_readme_preserves_assessment_section():
    """README.md preserves 'Защитный аудит' and documents optional SCOPE.md, local/private allowance, and metadata SSRF blocks."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Защитный аудит" in readme
    assert "необязательн" in readme.lower()
    assert "169.254.0.0/16" in readme
    assert "добавьте точный URL в раздел «Разрешённые изменения»" not in readme


def test_ui_server_preserves_assessment_routes():
    """ui_server or qwen_ui_server routes /assessment, /assessment.js, /assessment_checks.js."""
    candidates = [REPO_ROOT / "ui_server.py"]
    pkg_dir = REPO_ROOT / "qwen_ui_server"
    if pkg_dir.is_dir():
        candidates.extend(sorted(pkg_dir.glob("*.py")))
    combined = "\n".join(p.read_text(encoding="utf-8") for p in candidates if p.is_file())
    for route in ('"/assessment"', '"/assessment.js"', '"/assessment_checks.js"', '"/assessment_exports.js"'):
        assert re.search(re.escape(route), combined), f"Route {route} missing from backend"
