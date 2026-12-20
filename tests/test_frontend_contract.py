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
    "actions.js",
    "assessment_draft.js",
    "assessment_helpers.js",
    "assessment_openapi.js",
    "assessment_payloads.js",
    "assessment_queue.js",
    "assessment_renderers.js",
    "assessment_sync.js",
    "attachments.js",
    "browser_pane.js",
    "chat_commands.js",
    "chat_data.js",
    "constants.js",
    "dom.js",
    "flags.js",
    "markdown.js",
    "message_tools.js",
    "messages.js",
    "modals.js",
    "security_hints.js",
    "session_actions.js",
    "sessions.js",
    "sse_client.js",
    "state.js",
    "transport.js",
    "utils.js",
    "views.js",
    "vnc_client.js",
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
        assert "session-last-error" not in parser.seen_ids
        assert 'aria-describedby="llm-base-url-hint llm-base-url-error"' in html
        for summary in re.findall(r"<summary\b[^>]*>(.*?)</summary>", html, re.S):
            assert "<h2" not in summary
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
        for css_href in (
            "/styles/tokens.css",
            "/styles/base.css",
            "/styles/workbench.css",
            "/styles/browser_pane.css",
            "/styles/modals.css",
        ):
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
        assert {"assessment-connection-status", "assessment-reconnect"} <= parser.seen_ids
        links = re.findall(r'href="#(assessment-[^"]+)"', html)
        assert len(set(links)) == 9
        assert set(links) <= parser.seen_ids


class TestEsModuleGraphAndJsContracts:
    """Validate ES modules, shared constants, structural boundaries, and backend parity."""

    def test_es_modules_present_and_imports_resolve(self):
        modules_dir = WEB_DIR / "modules"
        assert modules_dir.is_dir(), "Missing web/modules/ directory"
        on_disk = {p.name for p in modules_dir.glob("*.js")}
        assert on_disk == set(EXPECTED_MODULES), (
            f"EXPECTED_MODULES mismatch vs web/modules/: missing={sorted(on_disk - set(EXPECTED_MODULES))}, extra={sorted(set(EXPECTED_MODULES) - on_disk)}"
        )
        for mod_name in EXPECTED_MODULES:
            assert (modules_dir / mod_name).is_file(), f"Missing web/modules/{mod_name}"

        resolved_main = _collect_js_imports(WEB_DIR / "app.js")
        resolved_assessment = _collect_js_imports(WEB_DIR / "assessment.js")
        resolved = resolved_main | resolved_assessment
        assessment_only = {
            "assessment_draft.js",
            "assessment_queue.js",
            "assessment_sync.js",
            "assessment_openapi.js",
        }
        for mod_name in EXPECTED_MODULES:
            target = resolved if mod_name in assessment_only else resolved_main
            assert (modules_dir / mod_name).resolve() in target, (
                f"Module web/modules/{mod_name} is not reachable from its entrypoint"
            )
        assert (WEB_DIR / "assessment_checks.js").resolve() in resolved
        assert (WEB_DIR / "assessment_exports.js").resolve() in resolved
        for assess_mod in (
            "assessment_helpers.js",
            "assessment_payloads.js",
            "assessment_draft.js",
            "assessment_renderers.js",
            "assessment_queue.js",
            "assessment_sync.js",
            "assessment_openapi.js",
        ):
            assert (modules_dir / assess_mod).is_file(), f"Missing web/modules/{assess_mod}"
            assert (modules_dir / assess_mod).resolve() in resolved_assessment, (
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
        sheets = (
            "tokens.css",
            "base.css",
            "workbench.css",
            "browser_pane.css",
            "modals.css",
            "assessment.css",
        )
        for sheet in sheets:
            assert (styles_dir / sheet).is_file(), f"Missing web/styles/{sheet}"
            assert f"/styles/{sheet}" in entry_css

        combined_css = "\n".join(
            (styles_dir / sheet).read_text(encoding="utf-8") for sheet in sheets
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
        for stale_var in ("--surface-elevated", "--surface-muted", "--success", "--warning"):
            assert stale_var not in combined_css, f"Undefined CSS token {stale_var} in styles"
        assert "--font-mono:" in (WEB_DIR / "styles" / "tokens.css").read_text(encoding="utf-8")
        browser_pane_css = (WEB_DIR / "styles" / "browser_pane.css").read_text(encoding="utf-8")
        assert ".browser-canvas:focus-visible" in browser_pane_css
        assert "outline: 2px solid transparent" in browser_pane_css

        app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        assert "requestAuthTokenFromTabs" in app_js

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
        'aria-controls="browser-pane"',
        'id="browser-badge"',
        'id="phase-return-browser-btn"',
        'id="browser-pane"',
        'id="browser-splitter"',
        'id="browser-canvas"',
        'id="browser-takeover-btn"',
        'id="browser-paste-btn"',
        'id="browser-copy-remote-btn"',
        'id="browser-snapshot-btn"',
        'id="browser-scale-btn"',
        'id="browser-fullscreen-btn"',
        'id="browser-hide-input-btn"',
        'id="browser-release-focus-btn"',
        'id="browser-close-btn"',
        'id="browser-paste-popover"',
        'id="browser-paste-input"',
        'id="browser-paste-send-btn"',
        'id="browser-paste-close-btn"',
        'id="browser-offline-overlay"',
        'id="browser-reconnect-btn"',
        'id="browser-privacy-overlay"',
        'id="browser-pane-resolution"',
        'id="export-log-label-text"',
        'id="export-note"',
    ):
        assert required_id in html, f"index.html missing {required_id}"
    assert "noVNC" not in html
    assert not re.search(r"<iframe\b", html, flags=re.IGNORECASE)
    assert not re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE)

    assessment_html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
    for required_id in (
        'id="assessment-import-chat"',
        'id="assessment-openapi-conflict"',
        'id="assessment-openapi-clear-spec"',
        'id="assessment-openapi-clear-url"',
    ):
        assert required_id in assessment_html, f"assessment.html missing {required_id}"
    assert not re.search(r"\bstyle\s*=", assessment_html, flags=re.IGNORECASE)

    browser_pane_css = (WEB_DIR / "styles" / "browser_pane.css").read_text(encoding="utf-8")
    workbench_css = (WEB_DIR / "styles" / "workbench.css").read_text(encoding="utf-8")
    for token in (
        "--browser-pane-width",
        "var(--topbar-height",
        ".browser-splitter",
        ".browser-pane.is-native-scale",
        ".browser-paste-popover",
    ):
        assert token in browser_pane_css, f"browser_pane.css missing {token}"
    assert "grid-column: 1 / -1" in workbench_css, "workbench.css missing grid-column: 1 / -1"


def test_wave3_shared_modules_and_app_startup_contract() -> None:
    """Verify Wave 3 deduplicated SSE/auth and assessment renderer helpers are wired cleanly."""
    sse_js = (WEB_DIR / "modules" / "sse_client.js").read_text(encoding="utf-8")
    assert "export function createSseSyncClient" in sse_js
    assert "export async function ensureCookielessTabToken" in sse_js
    assert not re.search(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b", sse_js)

    transport_js = (WEB_DIR / "modules" / "transport.js").read_text(encoding="utf-8")
    sync_js = (WEB_DIR / "modules" / "assessment_sync.js").read_text(encoding="utf-8")
    assert "./sse_client.js" in transport_js
    assert "./sse_client.js" in sync_js

    message_tools_js = (WEB_DIR / "modules" / "message_tools.js").read_text(encoding="utf-8")
    exports_js = (WEB_DIR / "assessment_exports.js").read_text(encoding="utf-8")
    assert "createAssessmentOutcomesTableElement" in message_tools_js
    assert "appendComparisonSummaryBlock" in message_tools_js
    assert "formatOutcomeSummaryEntry" in exports_js
    assert "formatComparisonDetailsSpec" in exports_js

    app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
    assert "export async function startInitialWorkbenchSync" in app_js
    assert "export function init" in app_js


def test_wave4_progress_triage_handoff_and_contrast_contract() -> None:
    """Verify Wave 4 DOM hooks, light-mode overlay contrast, HC focus, and module wiring."""
    assessment_html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
    for required_id in (
        'id="assessment-progress-wrap"',
        'id="assessment-progress-text"',
        'id="assessment-progress-bar"',
        'id="assessment-search-filter"',
        'id="assessment-visible-count"',
        'id="assessment-bulk-status"',
        'id="assessment-bulk-apply"',
        'id="assessment-bulk-delete"',
    ):
        assert required_id in assessment_html, f"assessment.html missing {required_id}"
    assert not re.search(r"\b(?:style|on[a-z]+)\s*=", assessment_html, flags=re.IGNORECASE)

    index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    assert 'id="browser-send-assessment-link"' in index_html
    assert "выводу инструментов" in index_html
    assert not re.search(r"\b(?:style|on[a-z]+)\s*=", index_html, flags=re.IGNORECASE)

    browser_pane_css = (WEB_DIR / "styles" / "browser_pane.css").read_text(encoding="utf-8")
    workbench_css = (WEB_DIR / "styles" / "workbench.css").read_text(encoding="utf-8")
    assert "color: #f1f5f9;" in browser_pane_css
    assert "color: #cbd5e1;" in browser_pane_css
    assert "@media (forced-colors: active)" in workbench_css
    assert ".tool-output-actions" in workbench_css
    assert ".md-code-actions" in workbench_css

    assessment_css = (WEB_DIR / "styles" / "assessment.css").read_text(encoding="utf-8")
    for cls in (".assessment-progress-wrap", ".assessment-progress-bar", ".assessment-bulk-bar"):
        assert cls in assessment_css, f"assessment.css missing {cls}"

    transport_js = (WEB_DIR / "modules" / "transport.js").read_text(encoding="utf-8")
    state_js = (WEB_DIR / "modules" / "state.js").read_text(encoding="utf-8")
    views_js = (WEB_DIR / "modules" / "views.js").read_text(encoding="utf-8")
    sync_js = (WEB_DIR / "modules" / "assessment_sync.js").read_text(encoding="utf-8")
    assert '"assessment_progress"' in transport_js
    assert '"assessment_progress"' in state_js
    assert "formatAssessmentProgressText" in views_js
    assert '"assessment_progress"' in sync_js

    helpers_js = (WEB_DIR / "modules" / "assessment_helpers.js").read_text(encoding="utf-8")
    message_tools_js = (WEB_DIR / "modules" / "message_tools.js").read_text(encoding="utf-8")
    markdown_js = (WEB_DIR / "modules" / "markdown.js").read_text(encoding="utf-8")
    browser_pane_js = (WEB_DIR / "modules" / "browser_pane.js").read_text(encoding="utf-8")
    modals_js = (WEB_DIR / "modules" / "modals.js").read_text(encoding="utf-8")
    assert "export function buildAssessmentHandoffUrl" in helpers_js
    assert "export function matchesFindingTextQuery" in helpers_js
    assert "export function filterAssessmentFindings" in helpers_js
    assert "buildAssessmentHandoffUrl" in message_tools_js
    assert "Копировать параметры" in message_tools_js
    assert "buildAssessmentHandoffUrl" in markdown_js
    assert "buildAssessmentHandoffUrl" in browser_pane_js
    assert "export function getOpenNativeDialog" in modals_js


def test_wave6_checks_exports_accessibility_and_dead_export_contracts() -> None:
    """Verify Wave 6 offline checks, HTML/SARIF exports, focus styles, and shared helpers."""
    checks_js = (WEB_DIR / "assessment_checks.js").read_text(encoding="utf-8")
    for token in (
        "extractFinalHttpHeaderBlock",
        "http.csp-weak",
        "http.hsts",
        "http.referrer-policy",
        "http.cors-wildcard-credentials",
        "http.cookie-samesite",
        "docker.no-new-privileges",
        "HostConfig.Binds",
        "stripPythonCommentsPreserveLines",
        "source.python.subprocess-shell",
        "source.python.unsafe-yaml",
    ):
        assert token in checks_js, f"assessment_checks.js missing {token}"

    exports_js = (WEB_DIR / "assessment_exports.js").read_text(encoding="utf-8")
    for token in ("semanticVersion", "defaultConfiguration", "@media print", "sev-critical", "По статусам:"):
        assert token in exports_js, f"assessment_exports.js missing {token}"

    message_tools_js = (WEB_DIR / "modules" / "message_tools.js").read_text(encoding="utf-8")
    workbench_css = (WEB_DIR / "styles" / "workbench.css").read_text(encoding="utf-8")
    assert 'setAttribute("tabindex", "0")' in message_tools_js
    assert ".tool-args-block:focus-visible" in workbench_css
    assert ".tool-output-pre:focus-visible" in workbench_css

    hints_js = (WEB_DIR / "modules" / "security_hints.js").read_text(encoding="utf-8")
    actions_js = (WEB_DIR / "modules" / "actions.js").read_text(encoding="utf-8")
    assert "export function readDockerSecurityContext" in hints_js
    assert "maybeOpenCommandsModal" in actions_js


def test_wave7_repeater_scanner_batch_and_a11y_contracts() -> None:
    """Verify Wave 7 Repeater/Diff, scanner import, OpenAPI batch queue, VNC controls, and dialog contracts."""
    index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    for required_id in (
        'id="browser-nav-back-btn"',
        'id="browser-nav-forward-btn"',
        'id="browser-nav-reload-btn"',
        'id="browser-paste-clipboard-btn"',
        'id="compare-diff-summary"',
        'id="commands-shortcuts"',
    ):
        assert required_id in index_html, f"index.html missing {required_id}"
    assert not re.search(r"\b(?:style|on[a-z]+)\s*=", index_html, flags=re.IGNORECASE)

    assessment_html = (WEB_DIR / "assessment.html").read_text(encoding="utf-8")
    for required_id in (
        'id="assessment-section-nav"',
        'id="assessment-openapi-select-all"',
        'id="assessment-openapi-select-get"',
        'id="assessment-openapi-select-none"',
        'id="assessment-openapi-add-queue"',
        'id="assessment-openapi-batch-list"',
        'id="assessment-replay-panel"',
        'id="assessment-replay-form"',
        'id="assessment-replay-url"',
        'id="assessment-replay-save-baseline"',
        'id="assessment-replay-add-finding"',
        'id="assessment-preset-select"',
        'id="assessment-preset-apply"',
        'id="assessment-preset-save"',
        'id="assessment-active-retry-failed"',
        'id="assessment-active-queue-status"',
        'id="assessment-scan-form"',
        'id="assessment-scan-tool"',
        'id="assessment-scan-content"',
        'id="assessment-scan-submit"',
        'value="scan"',
    ):
        assert required_id in assessment_html, f"assessment.html missing {required_id}"
    assert not re.search(r"\b(?:style|on[a-z]+)\s*=", assessment_html, flags=re.IGNORECASE)

    for rel_path, expected_tokens in (
        ("web/modules/utils.js", ("openConfirmDialog", "openPromptDialog")),
        ("web/modules/browser_pane.js", ("typeRemoteText", "sendRemoteClipboardText", "sendRemoteShortcut", "aria-valuenow")),
        ("web/modules/assessment_payloads.js", ("/api/assessment/replay", "/api/assessment/ingest-scan", "detectScannerToolOutput")),
        ("web/modules/assessment_renderers.js", ("renderAssessmentReplayResult",)),
        ("web/modules/transport.js", ("publishScanHandoff", "consumeScanHandoff")),
    ):
        content = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert not re.search(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b", content)
        for token in expected_tokens:
            assert token in content, f"{rel_path} missing {token}"

    for css_rel, cls in (
        ("web/styles/base.css", ".qwen-dialog"),
        ("web/styles/assessment.css", ".assessment-section-nav"),
        ("web/styles/assessment.css", ".assessment-diff-line-add"),
    ):
        css_text = (REPO_ROOT / css_rel).read_text(encoding="utf-8")
        assert cls in css_text, f"{css_rel} missing {cls}"


def test_wave8_css_consolidation_and_js_module_splits() -> None:
    """Verify Wave 8 shared base.css primitives, browser/modals CSS split, and JS monolith decomposition."""
    index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    for href in (
        "/styles/tokens.css",
        "/styles/base.css",
        "/styles/workbench.css",
        "/styles/browser_pane.css",
        "/styles/modals.css",
    ):
        assert f'href="{href}"' in index_html, f"index.html missing stylesheet link {href}"

    base_css = (WEB_DIR / "styles" / "base.css").read_text(encoding="utf-8")
    for token in (".inline-alert", ".auth-banner", "#assessment-auth-banner", ".modal-header", ".modal-close"):
        assert token in base_css, f"base.css missing shared primitive {token}"

    workbench_css = (WEB_DIR / "styles" / "workbench.css").read_text(encoding="utf-8")
    assert ".inline-alert" not in workbench_css
    assert ".auth-banner" not in workbench_css
    assert ".browser-pane" not in workbench_css
    assert ".modal-backdrop" not in workbench_css

    assessment_css = (WEB_DIR / "styles" / "assessment.css").read_text(encoding="utf-8")
    assert "#assessment-auth-title" not in assessment_css

    browser_pane_css = (WEB_DIR / "styles" / "browser_pane.css").read_text(encoding="utf-8")
    for token in (".browser-pane", ".browser-overlay", ".browser-splitter", ".app-shell.browser-open"):
        assert token in browser_pane_css, f"browser_pane.css missing {token}"

    modals_css = (WEB_DIR / "styles" / "modals.css").read_text(encoding="utf-8")
    for token in (".modal-backdrop", ".modal-dialog", "#chat-commands", ".compare-diff-summary", ".session-card"):
        assert token in modals_css, f"modals.css missing {token}"

    for rel_path, expected_syms in (
        ("web/modules/assessment_payloads.js", ("buildReplayPayload", "sendAssessmentReplay", "sendScanIngest", "detectScannerToolOutput")),
        ("web/modules/message_tools.js", ("renderAssistantToolCalls", "renderAssessmentToolBody", "createToolMessageEntry")),
        ("web/modules/session_actions.js", ("handleRefreshSessions", "handleDeleteSession", "handleBranchSession", "bindSessionActionEvents")),
    ):
        src = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert not re.search(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b", src)
        for sym in expected_syms:
            assert f"export function {sym}" in src or f"export async function {sym}" in src, (
                f"{rel_path} missing exported function {sym}"
            )

    helpers_js = (WEB_DIR / "modules" / "assessment_helpers.js").read_text(encoding="utf-8")
    messages_js = (WEB_DIR / "modules" / "messages.js").read_text(encoding="utf-8")
    actions_js = (WEB_DIR / "modules" / "actions.js").read_text(encoding="utf-8")
    assert './assessment_payloads.js"' in helpers_js
    assert './message_tools.js"' in messages_js
    assert './session_actions.js"' in actions_js


def test_wave9_sqlite_backup_and_header_prefix_contracts() -> None:
    """Verify Wave 9 SQLite backup button/download wiring and proxy- header prefix guard."""
    index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    assert 'id="chat-db-backup-btn"' in index_html
    assert not re.search(r"\b(?:style|on[a-z]+)\s*=", index_html, flags=re.IGNORECASE)

    dom_js = (WEB_DIR / "modules" / "dom.js").read_text(encoding="utf-8")
    assert 'chatDbBackupBtn: "chat-db-backup-btn"' in dom_js

    transport_js = (WEB_DIR / "modules" / "transport.js").read_text(encoding="utf-8")
    assert "export async function apiDownloadBlob" in transport_js

    chat_data_js = (WEB_DIR / "modules" / "chat_data.js").read_text(encoding="utf-8")
    assert "/api/chat/db-backup" in chat_data_js
    assert "chat-db-backup-btn" in chat_data_js
    assert "downloadBlobFile" in chat_data_js

    helpers_js = (WEB_DIR / "modules" / "assessment_helpers.js").read_text(encoding="utf-8")
    assert 'startsWith("proxy-")' in helpers_js
