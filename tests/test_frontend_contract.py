"""Frontend CSP, ES module graph, static serving, and JS contract tests."""

from __future__ import annotations

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from tests.conftest import REPO_ROOT

WEB_DIR = REPO_ROOT / "web"
EXPECTED_MODULES = (
    "attachments.js",
    "constants.js",
    "dom.js",
    "utils.js",
    "markdown.js",
    "state.js",
    "flags.js",
    "security_hints.js",
    "transport.js",
    "messages.js",
    "modals.js",
    "views.js",
    "actions.js",
    "vnc_client.js",
    "browser_pane.js",
)
IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]*\s+from\s+)?|export\s+[^'"]*\s+from\s+)['"](\.[^'"]+)['"]"""
)


class _HtmlInspector(HTMLParser):
    """Collect scripts, inline attributes, meta CSP tags, and form nesting."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[dict] = []
        self.inline_styles: list[str] = []
        self.inline_handlers: list[tuple[str, str]] = []
        self.csp_metas: list[str] = []
        self.open_tags: list[str] = []
        self.seen_ids: set[str] = set()
        self.duplicate_ids: list[str] = []
        self.api_key_in_form = False
        self.in_script = False
        self.current_script_attrs: dict[str, str | None] = {}
        self.current_script_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.open_tags.append(tag.lower())
        elem_id = attr_map.get("id")
        if elem_id:
            if elem_id in self.seen_ids:
                self.duplicate_ids.append(elem_id)
            self.seen_ids.add(elem_id)
        if "style" in attr_map:
            self.inline_styles.append(tag)
        for k in attr_map:
            if k.lower().startswith("on"):
                self.inline_handlers.append((tag, k))
        if tag.lower() == "meta" and (attr_map.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp_metas.append(attr_map.get("content") or "")
        if tag.lower() == "input" and attr_map.get("id") == "llm-api-key-input":
            if "form" in self.open_tags:
                self.api_key_in_form = True
        if tag.lower() == "script":
            self.in_script = True
            self.current_script_attrs = attr_map
            self.current_script_body = []

    def handle_data(self, data: str) -> None:
        if self.in_script:
            self.current_script_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self.in_script:
            self.scripts.append(
                {
                    "attrs": self.current_script_attrs,
                    "body": "".join(self.current_script_body).strip(),
                }
            )
            self.in_script = False
        if t in self.open_tags:
            idx = len(self.open_tags) - 1 - self.open_tags[::-1].index(t)
            del self.open_tags[idx:]


def _collect_js_imports(entry: Path) -> set[Path]:
    """Recursively resolve relative ES module imports starting from entry."""
    visited: set[Path] = set()
    stack = [entry.resolve()]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        text = cur.read_text(encoding="utf-8")
        for rel in IMPORT_RE.findall(text):
            target = (cur.parent / rel).resolve()
            assert target.is_file(), f"Broken ES import {rel!r} in {cur.relative_to(REPO_ROOT)}"
            stack.append(target)
    return visited


class TestIndexHtmlCspAndA11y:
    """Validate web/index.html CSP compliance, module entrypoint, and semantic forms."""

    def test_index_html_csp_and_no_inline_code(self):
        html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        parser = _HtmlInspector()
        parser.feed(html)

        assert not parser.inline_styles, f"Inline style= found on: {parser.inline_styles}"
        assert not parser.inline_handlers, f"Inline on*= handlers found: {parser.inline_handlers}"
        assert not parser.duplicate_ids, f"Duplicate id= attributes found: {parser.duplicate_ids}"
        assert parser.csp_metas, "Missing <meta http-equiv='Content-Security-Policy'> fallback"
        csp = parser.csp_metas[0]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "base-uri 'none'" in csp
        assert "form-action 'self'" in csp

        assert len(parser.scripts) == 1
        main_script = parser.scripts[0]
        assert main_script["body"] == "", "Inline <script> body must be empty"
        assert main_script["attrs"].get("type") == "module"
        assert main_script["attrs"].get("src") in ("/app.js", "app.js")
        assert parser.api_key_in_form, "#llm-api-key-input should be wrapped in a <form>"
        for required_id in (
            "open-assessment",
            "health-llm",
            "health-llm-badge",
            "health-llm-model",
            "health-llm-detail",
            "llm-key-form",
            "llm-key-remember",
            "llm-key-storage-hint",
            "llm-key-required-hint",
            "composer-key-warning",
            "toast-polite",
            "toast-assertive",
            "jump-to-bottom-btn",
            "auth-error-banner",
            "reauth-form",
            "reauth-token-input",
            "cancel-turn-btn",
        ):
            assert f'id="{required_id}"' in html, f"Missing #{required_id} in web/index.html"
        assert "ollama" not in html.lower()
        assert 'value="aimlapi"' in html
        assert 'value="openai"' in html
        assert 'aria-busy=' in html
        assert re.search(r'id="edit-scope-btn"[^>]*\bdisabled\b', html)
        assert re.search(r'id="empty-scope-btn"[^>]*\bdisabled\b', html)
        assert not re.search(r'id="flag-bypass"[^>]*\bchecked\b', html)
        assert re.search(r'id="flag-bypass-warning"[^>]*\bhidden\b', html)
        assert re.search(r'id="composer-bypass-btn"[^>]*aria-pressed="false"', html)
        assert "Применить (/new)" not in html
        assert "для применения в активном чате" not in html
        assert "Сбросить чат (/new)" in html

        # Stage 4 modular styles & workbench a11y/UX
        for css_href in ("/styles/tokens.css", "/styles/base.css", "/styles/workbench.css"):
            assert f'href="{css_href}"' in html, f"Missing stylesheet link {css_href} in web/index.html"
        assert '<h1 class="brand-title">' in html
        for elem_id in (
            "app-shell",
            "topbar",
            "main-pane",
            "build-no-cache",
            "flag-model-clear-btn",
            "empty-error-banner",
            "empty-error-dismiss",
            "advanced-flags-details",
            "flag-max-steps",
            "flag-read-timeout",
            "flag-max-tokens",
            "flag-history-limit",
            "flag-token-limit",
            "flag-temperature",
            "flag-host-network",
            "flag-local-llm-uds",
            "session-step-progress",
            "phase-banner-step",
        ):
            assert f'id="{elem_id}"' in html, f"Missing #{elem_id} in web/index.html"
        assert re.search(r'id="open-logs-btn"[^>]*aria-label=', html)
        assert re.search(r'id="context-budget-bar"[^>]*aria-label=', html)
        assert re.search(r'id="logs-stream"[^>]*tabindex="0"', html)
        assert "caido" not in html.lower()
        assert 'id="flag-proxy"' not in html
        assert 'id="flag-caido"' not in html
        assert 'id="caido-login-modal"' not in html

    def test_assessment_html_csp_and_no_inline_code(self):
        html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
        parser = _HtmlInspector()
        parser.feed(html)

        assert not parser.inline_styles, f"Inline style= found in assessment.html on: {parser.inline_styles}"
        assert not parser.inline_handlers, f"Inline on*= handlers in assessment.html: {parser.inline_handlers}"
        assert not parser.duplicate_ids, f"Duplicate id= attributes in assessment.html: {parser.duplicate_ids}"
        assert parser.csp_metas, "Missing <meta http-equiv='Content-Security-Policy'> in web/assessment.html"
        csp = parser.csp_metas[0]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "base-uri 'none'" in csp
        assert "form-action 'self'" in csp

        assert len(parser.scripts) == 1
        main_script = parser.scripts[0]
        assert main_script["body"] == "", "Inline <script> body in assessment.html must be empty"
        assert main_script["attrs"].get("type") == "module"
        assert main_script["attrs"].get("src") in ("/assessment.js", "assessment.js")
        assert "ollama" not in html.lower()
        assert "требуют точного URL в разделе «Разрешённые изменения»" not in html
        assert "URL должен быть указан в разделе «Разрешённые цели»" not in html
        assessment_js = (WEB_DIR / "assessment.js").read_text(encoding="utf-8")
        assert "требует точного URL в разделе «Разрешённые изменения»" not in assessment_js
        views_js = (WEB_DIR / "modules" / "views.js").read_text(encoding="utf-8")
        assert "State-Changing" in views_js
        assert 'aria-live="polite"' in html and 'aria-atomic="true"' in html


class TestEsModuleGraphAndJsContracts:
    """Validate ES modules, shared constants, structural boundaries, and backend parity."""

    def test_es_modules_present_and_imports_resolve(self):
        modules_dir = WEB_DIR / "modules"
        assert modules_dir.is_dir(), "Missing web/modules/ directory"
        for mod_name in EXPECTED_MODULES:
            assert (modules_dir / mod_name).is_file(), f"Missing web/modules/{mod_name}"

        resolved_main = _collect_js_imports(WEB_DIR / "app.js")
        for mod_name in EXPECTED_MODULES:
            assert (modules_dir / mod_name).resolve() in resolved_main, (
                f"Module web/modules/{mod_name} is not reachable from web/app.js"
            )
        resolved = resolved_main | _collect_js_imports(WEB_DIR / "assessment.js")
        assert (WEB_DIR / "assessment_checks.js").resolve() in resolved
        assert (WEB_DIR / "assessment_exports.js").resolve() in resolved
        for assess_mod in (
            "assessment_helpers.js",
            "assessment_draft.js",
            "assessment_renderers.js",
            "assessment_queue.js",
            "assessment_sync.js",
            "assessment_openapi.js",
        ):
            assert (modules_dir / assess_mod).is_file(), f"Missing web/modules/{assess_mod}"
            assert (modules_dir / assess_mod).resolve() in resolved, (
                f"Module web/modules/{assess_mod} is not reachable from web/assessment.js"
            )

        # DOM-free modules must never pull dom.js into their import closure.
        dom_path = (modules_dir / "dom.js").resolve()
        for pure_mod in ("state.js", "flags.js", "security_hints.js"):
            deps = _collect_js_imports(modules_dir / pure_mod)
            assert dom_path not in deps, f"{pure_mod} must remain decoupled from dom.js"

        # Shared assessment DOM builders live in assessment_renderers.js and are reused by messages.js.
        renderers_path = (modules_dir / "assessment_renderers.js").resolve()
        messages_deps = _collect_js_imports(modules_dir / "messages.js")
        assert renderers_path in messages_deps
        direct_renderer_imports = {
            (renderers_path.parent / rel).resolve()
            for rel in IMPORT_RE.findall(renderers_path.read_text(encoding="utf-8"))
        }
        assert dom_path not in direct_renderer_imports

        exports_by_file: dict[Path, set[str]] = {}
        for js_path in resolved:
            src = js_path.read_text(encoding="utf-8")
            exported = set(
                re.findall(
                    r"export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)",
                    src,
                )
            )
            for grp in re.findall(r"export\s*\{([^}]+)\}", src):
                for item in grp.split(","):
                    parts = item.strip().split()
                    if parts:
                        exported.add(parts[-1])
            exports_by_file[js_path] = exported

        for js_path in resolved:
            src = js_path.read_text(encoding="utf-8")
            for syms, rel in re.findall(
                r"import\s*\{([^}]+)\}\s*from\s*['\"](\.[^'\"]+)['\"]", src, re.S
            ):
                target = (js_path.parent / rel).resolve()
                for raw in syms.split(","):
                    cleaned = raw.strip()
                    if not cleaned:
                        continue
                    orig = cleaned.split()[0]
                    assert orig in exports_by_file[target], (
                        f"Missing export {orig!r} in {target.name} imported by {js_path.name}"
                    )

    def test_constants_and_backend_alignment(self):
        import qwen_common
        from qwen_ui_server import constants as ui_constants

        constants_js = (WEB_DIR / "modules" / "constants.js").read_text(encoding="utf-8")
        assert ui_constants.MAX_LOGS == 4000
        assert re.search(rf"\bMAX_LOGS\s*=\s*{ui_constants.MAX_LOGS}\b", constants_js)
        assert qwen_common.DEFAULT_OPENAI_URL in constants_js
        assert qwen_common.DEFAULT_AIMLAPI_URL in constants_js
        assert qwen_common.DEFAULT_AIMLAPI_MODEL in constants_js
        assert qwen_common.DEFAULT_OPENAI_MODEL in constants_js
        assert 'VALID_LLM_PROVIDERS = ["aimlapi", "openai"]' in constants_js
        assert "ollama" not in constants_js.lower()

    def test_security_and_structural_js_contracts(self):
        """Enforce codebase-wide security bans and cross-layer wire contracts without brittle local-var regexes."""
        all_js = {
            p.relative_to(WEB_DIR).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(WEB_DIR.rglob("*.js"))
        }
        workbench_bundle = "\n".join(
            src
            for rel, src in all_js.items()
            if rel == "app.js" or (rel.startswith("modules/") and not rel.startswith("modules/assessment"))
        )
        assessment_bundle = "\n".join(
            src
            for rel, src in all_js.items()
            if rel.startswith("assessment") or rel.startswith("modules/assessment")
        )
        combined_all = "\n".join(all_js.values())

        # Product/security negative invariants across all static JS assets
        assert "ollama" not in combined_all.lower()
        assert "/api/events?token=" not in combined_all
        assert "buildSseUrl" not in combined_all
        assert "beforeunload" not in workbench_bundle, "Keep bfcache enabled on main workbench (use pagehide)"
        assert "QwenAssessmentChecks" not in all_js["assessment_checks.js"]
        assert "new URL(" not in all_js["modules/modals.js"], "Modals must use shared safe-URL sanitizer"
        assert "function ensureCsrfToken" not in all_js["modules/assessment_helpers.js"], (
            "HTTP/CSRF helpers must live in transport.js"
        )
        assert 'role", error ? "alert" : "status"' not in assessment_bundle
        assert "outcomes.length > 8" not in assessment_bundle
        assert 'result.status === "error" || result.status === "inconclusive"' not in assessment_bundle

        # Backend public_assessment_args wire keys exposed in Approval Dock renderer
        views_js = all_js["modules/views.js"]
        for dock_key in (
            "body_keys",
            "json_body_keys",
            "raw_request_summary",
            "setup_summary",
            "has_authorization",
            "has_cookie",
            "has_owner_creds",
            "has_other_creds",
            "has_custom_headers",
            "other_url",
            "include_unauth",
        ):
            assert f'"{dock_key}"' in views_js, f"Missing P1 Approval Dock key {dock_key!r} in views.js"

        # Assessment UI contract tags and filter elements
        assessment_html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
        for filter_id in (
            "assessment-severity-filter",
            "assessment-owasp-filter",
            "assessment-source-filter",
            "assessment-status-filter",
        ):
            assert f'id="{filter_id}"' in assessment_html
        assert "CWE-693" in all_js["assessment_checks.js"]
        assert "API8:2023" in all_js["assessment_checks.js"]
        assert '"$schema": "https://json.schemastore.org/sarif-2.1.0.json"' in all_js["assessment_exports.js"] or (
            "sarif-2.1.0.json" in all_js["assessment_exports.js"]
        )

    def test_assessment_catalog_frontend_parity(self):
        from qwen_ui_server import api_assessment, assessment_runner

        catalog = assessment_runner.get_assessment_catalog()
        assessment_html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
        assessment_helpers_js = (WEB_DIR / "modules" / "assessment_helpers.js").read_text(encoding="utf-8")

        for scenario in assessment_runner.SCENARIOS:
            assert f'value="{scenario}"' in assessment_html
            assert f"{scenario}:" in assessment_helpers_js

        for check_name in api_assessment.API_CHECKS:
            assert f'value="{check_name}"' in assessment_html
            assert f'"{check_name}"' in assessment_helpers_js
            assert f"{check_name}:" in assessment_helpers_js

        for rule_list in catalog.get("api", {}).get("rules", {}).values():
            for rule_id in rule_list:
                assert f'"{rule_id}"' in assessment_helpers_js, (
                    f"Missing rule {rule_id!r} in RETEST_SCENARIOS in assessment_helpers.js"
                )

        # Full active.* + api.* retest rule parity against RULE_CLASSIFICATION
        for rule_id in assessment_runner.RULE_CLASSIFICATION:
            assert f'"{rule_id}"' in assessment_helpers_js, (
                f"Missing RULE_CLASSIFICATION rule {rule_id!r} in assessment_helpers.js"
            )

        # HTTP methods, GET-only scenarios, and mutating methods parity
        for method in assessment_runner.SUPPORTED_METHODS:
            assert f'"{method}"' in assessment_helpers_js
        for scenario in assessment_runner.GET_ONLY_SCENARIOS:
            assert f'"{scenario}"' in assessment_helpers_js
        for method in assessment_runner.MUTATING_METHODS:
            assert f'"{method}"' in assessment_helpers_js

        # Disallowed custom headers parity against qwen_ui_server.http_client.DISALLOWED_CUSTOM_HEADERS
        from qwen_ui_server import http_client

        disallowed_match = re.search(
            r"export const DISALLOWED_CUSTOM_HEADERS = new Set\(\[(.*?)\]\);",
            assessment_helpers_js,
            re.DOTALL,
        )
        assert disallowed_match is not None, "Missing exported DISALLOWED_CUSTOM_HEADERS Set in assessment_helpers.js"
        fe_disallowed = set(re.findall(r'"([^"]+)"', disallowed_match.group(1)))
        assert fe_disallowed == set(http_client.DISALLOWED_CUSTOM_HEADERS)

        # Limits and HTML5 number input step validity parity
        limits = catalog.get("limits", {})
        max_delay_ms = int(limits["max_delay_ms"])
        max_url_length = int(limits["max_url_length"])
        assert f"num > {max_delay_ms}" in assessment_helpers_js
        assert f'maxlength="{max_url_length}"' in assessment_html
        assessment_checks_js = (WEB_DIR / "assessment_checks.js").read_text(encoding="utf-8")
        assert int(limits["max_openapi_bytes"]) == 512 * 1024
        assert "MAX_ARTIFACT_BYTES = 512 * 1024" in assessment_checks_js

        for delay_id in ("assessment-active-delay", "assessment-access-delay", "assessment-api-delay"):
            tag_match = re.search(rf'<input[^>]*id="{delay_id}"[^>]*>', assessment_html)
            assert tag_match is not None, f"Missing #{delay_id} input in web/assessment.html"
            tag = tag_match.group(0)
            attrs = dict(re.findall(r'(\w+)="([^"]*)"', tag))
            min_val = int(attrs["min"])
            max_val = int(attrs["max"])
            step_val = int(attrs["step"])
            default_val = int(attrs["value"])
            assert max_val == max_delay_ms
            assert min_val <= default_val <= max_val
            assert (default_val - min_val) % step_val == 0, (
                f"#{delay_id} default value={default_val} fails HTML5 step={step_val} with min={min_val}"
            )

        # Ensure web/assessment.html has zero duplicate id= attributes
        inspector = _HtmlInspector()
        inspector.feed(assessment_html)
        assert not inspector.duplicate_ids, (
            f"Duplicate id= attributes in web/assessment.html: {inspector.duplicate_ids}"
        )
        assert 'id="assessment-active-scenarios-box"' in assessment_html
        assert 'id="assessment-api-checks-box"' in assessment_html
        for p1_id in (
            "assessment-openapi-url",
            "assessment-active-cancel",
            "assessment-access-cancel",
            "assessment-api-cancel",
            "assessment-finding-owasp",
            "assessment-finding-cwe",
        ):
            assert f'id="{p1_id}"' in assessment_html, f"Missing #{p1_id} in web/assessment.html"
        assert "OpenAPI инвентаризация и схема" in assessment_html
        assert re.search(
            r'id="assessment-scope-viewer".*?<summary>.*?id="assessment-scope-dirty-hint".*?</summary>',
            assessment_html,
            re.DOTALL,
        )
        assert re.search(
            r'class="panel assessment-panel assessment-results"[^>]*aria-labelledby="assessment-api-title"',
            assessment_html,
        )
        assert re.search(
            r'id="assessment-openapi-base-url"[^>]*aria-label=',
            assessment_html,
        )

    def test_styles_css_required_fixes(self):
        entry_css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
        styles_dir = WEB_DIR / "styles"
        assert styles_dir.is_dir(), "Missing web/styles/ modular directory"
        for sheet in ("tokens.css", "base.css", "workbench.css", "assessment.css"):
            assert (styles_dir / sheet).is_file(), f"Missing web/styles/{sheet}"
            assert f"/styles/{sheet}" in entry_css

        combined_css = "\n".join(
            (styles_dir / sheet).read_text(encoding="utf-8")
            for sheet in ("tokens.css", "base.css", "workbench.css", "assessment.css")
        )
        assert ".phase-streaming" in combined_css
        assert "prefers-reduced-motion" in combined_css
        assert ".approval-card" in combined_css
        assert ".empty-error-mobile" in combined_css
        assert ".empty-error-mobile:not([hidden])" in combined_css
        assert ".thinking-block" in combined_css
        assert ".assessment-severity-bar" in combined_css
        assert ".assessment-panel fieldset fieldset" in combined_css
        assert "#assessment-auth-banner" in combined_css

    def test_js_syntax_and_markdown_checks(self):
        """Check JS syntax via node --check and unit tests via node --test (fail if CI=true and node missing)."""
        js_files = sorted(WEB_DIR.rglob("*.js"))
        assert js_files, "No JS files found under web/"
        unit_test_files = sorted((REPO_ROOT / "tests").glob("test_*.mjs"))
        assert unit_test_files, "Missing frontend unit tests"

        node = shutil.which("node")
        if not node:
            if os.environ.get("CI") == "true":
                pytest.fail("node is required in CI to run JS syntax and unit tests")
            pytest.skip("node not found in PATH; skipping JS syntax and unit tests")

        already_checked = os.environ.get("QWEN_JS_CHECKS_DONE") == "1"
        for js_file in [*js_files, *unit_test_files]:
            text = js_file.read_text(encoding="utf-8")
            assert text.strip(), f"Empty JS file: {js_file}"
            if already_checked:
                continue
            proc = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"node --check failed on {js_file}: {proc.stderr}"

        markdown_text = (WEB_DIR / "modules" / "markdown.js").read_text(encoding="utf-8")
        assert "export function renderMarkdown" in markdown_text
        markdown_url = (WEB_DIR / "modules" / "markdown.js").as_uri()
        script = (
            f"import assert from 'node:assert/strict'; "
            f"import {{ renderMarkdown }} from '{markdown_url}'; "
            f"assert.equal(typeof renderMarkdown, 'function');"
        )
        probe = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=False)
        if probe.returncode != 0 and "document is not defined" not in probe.stderr:
            pytest.fail(f"Unexpected error importing markdown.js in node: {probe.stderr}")

        if already_checked:
            return
        unit_proc = subprocess.run([node, "--test", *map(str, unit_test_files)], capture_output=True, text=True, check=False)
        assert unit_proc.returncode == 0, (
            f"node --test failed:\n{unit_proc.stdout}\n{unit_proc.stderr}"
        )


def test_embedded_browser_pane_dom_and_csp_contract() -> None:
    """Verify embedded VNC browser DOM structure exists cleanly without inline CSS/JS or loose CSP."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    for required_id in (
        'id="toggle-browser-btn"',
        'id="browser-badge"',
        'id="phase-return-browser-btn"',
        'id="browser-pane"',
        'id="browser-canvas"',
        'id="browser-takeover-btn"',
        'id="browser-hide-input-btn"',
        'id="browser-release-focus-btn"',
        'id="browser-close-btn"',
        'id="browser-offline-overlay"',
        'id="browser-privacy-overlay"',
        'id="browser-pane-resolution"',
    ):
        assert required_id in html, f"index.html missing {required_id}"
    assert "noVNC" not in html
    assert not re.search(r"<iframe\b", html, flags=re.IGNORECASE)
    assert not re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE)

