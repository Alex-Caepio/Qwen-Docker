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
    "constants.js",
    "dom.js",
    "utils.js",
    "markdown.js",
    "state.js",
    "transport.js",
    "messages.js",
    "modals.js",
    "views.js",
    "actions.js",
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
        self.api_key_in_form = False
        self.in_script = False
        self.current_script_attrs: dict[str, str | None] = {}
        self.current_script_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.open_tags.append(tag.lower())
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
        assert parser.csp_metas, "Missing <meta http-equiv='Content-Security-Policy'> fallback"
        csp = parser.csp_metas[0]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "base-uri 'none'" in csp

        assert len(parser.scripts) == 1
        main_script = parser.scripts[0]
        assert main_script["body"] == "", "Inline <script> body must be empty"
        assert main_script["attrs"].get("type") == "module"
        assert main_script["attrs"].get("src") in ("/app.js", "app.js")
        assert parser.api_key_in_form, "#llm-api-key-input should be wrapped in a <form>"
        for required_id in ("open-assessment", "llm-key-form", "toast-polite", "toast-assertive", "jump-to-bottom-btn"):
            assert f'id="{required_id}"' in html, f"Missing #{required_id} in web/index.html"
        assert 'aria-busy=' in html


class TestEsModuleGraphAndJsContracts:
    """Validate ES modules, shared constants, safety patterns, and CSS rules."""

    def test_es_modules_present_and_imports_resolve(self):
        modules_dir = WEB_DIR / "modules"
        assert modules_dir.is_dir(), "Missing web/modules/ directory"
        for mod_name in EXPECTED_MODULES:
            assert (modules_dir / mod_name).is_file(), f"Missing web/modules/{mod_name}"

        resolved = _collect_js_imports(WEB_DIR / "app.js")
        for mod_name in EXPECTED_MODULES:
            assert (modules_dir / mod_name).resolve() in resolved, (
                f"Module web/modules/{mod_name} is not reachable from web/app.js"
            )

    def test_constants_and_backend_alignment(self):
        import qwen_common

        constants_js = (WEB_DIR / "modules" / "constants.js").read_text(encoding="utf-8")
        assert re.search(r"\bMAX_LOGS\s*=\s*1000\b", constants_js)
        assert qwen_common.DEFAULT_OPENAI_URL in constants_js
        assert qwen_common.DEFAULT_AIMLAPI_URL in constants_js

    def test_security_and_lifecycle_js_contracts(self):
        js_sources = {
            p.name: p.read_text(encoding="utf-8")
            for p in [WEB_DIR / "app.js", *sorted((WEB_DIR / "modules").glob("*.js"))]
        }
        combined = "\n".join(js_sources.values())

        assert 'ev.code === "KeyY"' not in combined and "ev.code === 'KeyY'" not in combined
        assert "replaceState" in combined
        assert "pagehide" in combined
        assert "beforeunload" not in combined
        assert "state_seq" in combined
        assert "heartbeat" in combined
        assert "X-Qwen-CSRF" in combined or "csrf_token" in combined
        assert "lastRenderedLogCount" not in combined
        assert "createMessageNode" not in combined
        assert "closest(" in combined
        assert "confirm_base_url" in combined
        actions_js = js_sources["actions.js"]
        assert 'provider === "ollama"' in actions_js
        assert 'isApproveKey' in actions_js
        # Ensure Enter is NOT part of isApproveKey
        approve_line = [line for line in actions_js.splitlines() if "const isApproveKey" in line]
        assert approve_line and "Enter" not in approve_line[0]

    def test_styles_css_required_fixes(self):
        css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
        assert ".phase-streaming" in css
        assert "prefers-reduced-motion" in css
        assert ".approval-card" in css

    def test_js_syntax_and_markdown_checks(self):
        """Check JS syntax via node --check (when available) plus Python structural checks."""
        js_files = sorted(WEB_DIR.rglob("*.js"))
        assert js_files, "No JS files found under web/"
        node = shutil.which("node")
        for js_file in js_files:
            text = js_file.read_text(encoding="utf-8")
            assert text.strip(), f"Empty JS file: {js_file}"
            if node:
                proc = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True, check=False)
                assert proc.returncode == 0, f"node --check failed on {js_file}: {proc.stderr}"
            else:
                assert "export " in text or "=>" in text or "function" in text

        markdown_text = (WEB_DIR / "modules" / "markdown.js").read_text(encoding="utf-8")
        assert "export function renderMarkdown" in markdown_text
        if node:
            markdown_url = (WEB_DIR / "modules" / "markdown.js").as_uri()
            script = (
                f"import assert from 'node:assert/strict'; "
                f"import {{ renderMarkdown }} from '{markdown_url}'; "
                f"assert.equal(typeof renderMarkdown, 'function');"
            )
            probe = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=False)
            if probe.returncode != 0 and "document is not defined" not in probe.stderr:
                pytest.fail(f"Unexpected error importing markdown.js in node: {probe.stderr}")
