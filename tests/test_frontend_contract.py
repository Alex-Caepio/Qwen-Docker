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
    "flags.js",
    "security_hints.js",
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
        ):
            assert f'id="{elem_id}"' in html, f"Missing Stage 4 #{elem_id} in web/index.html"
        assert re.search(r'id="open-logs-btn"[^>]*aria-label=', html)
        assert re.search(r'id="context-budget-bar"[^>]*aria-label=', html)
        assert re.search(r'id="logs-stream"[^>]*tabindex="0"', html)
        assert re.search(r'id="caido-login-logs"[^>]*tabindex="0"', html)


class TestEsModuleGraphAndJsContracts:
    """Validate ES modules, shared constants, safety patterns, and CSS rules."""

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
        assert (modules_dir / "assessment_helpers.js").resolve() in resolved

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

        constants_js = (WEB_DIR / "modules" / "constants.js").read_text(encoding="utf-8")
        assert re.search(r"\bMAX_LOGS\s*=\s*1000\b", constants_js)
        assert qwen_common.DEFAULT_OPENAI_URL in constants_js
        assert qwen_common.DEFAULT_AIMLAPI_URL in constants_js
        assert qwen_common.DEFAULT_AIMLAPI_MODEL in constants_js
        assert qwen_common.DEFAULT_OPENAI_MODEL in constants_js
        assert 'VALID_LLM_PROVIDERS = ["aimlapi", "openai"]' in constants_js
        assert "ollama" not in constants_js.lower()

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
        constants_js = js_sources["constants.js"]
        flags_js = js_sources["flags.js"]
        messages_js = js_sources["messages.js"]
        modals_js = js_sources["modals.js"]
        security_hints_js = js_sources["security_hints.js"]
        state_js = js_sources["state.js"]
        transport_js = js_sources["transport.js"]
        utils_js = js_sources["utils.js"]
        views_js = js_sources["views.js"]

        assert "ollama" not in combined.lower()
        assert 'isApproveKey' in actions_js
        # Ensure Enter is NOT part of isApproveKey
        approve_line = [line for line in actions_js.splitlines() if "const isApproveKey" in line]
        assert approve_line and "Enter" not in approve_line[0]

        # Stage 1 regressions:
        # 1. No unconditional confirm_base_url: true on quiet unconfirmed custom base_url refreshes,
        #    and send provider on POST /api/llm/key + per-provider key status rendering
        assert re.search(r"\bAPPROVAL_SHORTCUT_DEBOUNCE_MS\s*=\s*350\b", constants_js)
        assert "getBaseUrlConfirmationState" in flags_js
        assert "confirmedBaseUrls" in state_js and "confirmedBaseUrls" in flags_js
        assert "api_keys_set" in flags_js and "key_sources" in flags_js
        assert re.search(r"if\s*\(\s*quiet\s*&&\s*isCustomUrl\s*&&\s*!isConfirmed\s*\)", actions_js)
        assert "if (!quiet || (isCustomUrl && isConfirmed))" in actions_js
        assert 'apiPost("/api/llm/key", { provider, api_key: key })' in actions_js
        assert 'apiPost("/api/llm/key", { provider, api_key: "" })' in actions_js

        # 2. assistant_delta state_seq deduplication and streaming aria-busy
        assert "lastDeltaSeq" in state_js
        assert "payload.state_seq" in messages_js
        assert "data?.state_seq" in transport_js
        assert 'setAttribute("aria-busy", "true")' in messages_js

        # 3. Approval shortcut container allowance (<details id="approval-json-details">), Esc, 350ms debounce
        assert "allowContainers" in utils_js
        assert "allowContainers: [els.approvalJsonDetails]" in actions_js
        assert "APPROVAL_SHORTCUT_DEBOUNCE_MS" in actions_js
        assert "if (hasPendingApproval" in actions_js

        # 4. SCOPE.md initialStateLoaded guards & caidoRenderState MAX_LOGS cap
        assert "if (!store.initialStateLoaded) return;" in modals_js
        assert "Math.min(MAX_LOGS, renderState.count + 1)" in modals_js and "recordAppendedLogState(caidoRenderState" in modals_js
        assert "els.editScopeBtn.disabled = !loaded;" in views_js
        assert "els.emptyScopeBtn.disabled = !store.initialStateLoaded;" in messages_js

        # Stage 2 regressions:
        # 1. Safe-by-default bypass_permissions: false + confirm_base_url on session start
        assert re.search(r"\bbypass_permissions:\s*false\b", constants_js)
        assert "requestPayload.confirm_base_url = true;" in actions_js
        assert "window.confirm(" in actions_js

        # 2. No ?token= in SSE URLs, ?code= cleanup, fetch ReadableStream SSE parser, persistent auth recovery
        assert "/api/events?token=" not in combined
        assert "buildSseUrl" not in combined
        assert 'params.delete("token")' in transport_js
        assert 'params.delete("code")' in transport_js
        assert "createSseFrameParser" in transport_js
        assert "connectFetchSSE" in transport_js
        assert "getReader" in transport_js
        assert "res.status === 401 || res.status === 403" in transport_js
        assert "store.authFailed" in transport_js and "authFailed: false" in state_js
        assert "renderAuthBanner" in views_js
        assert "submitReauthToken" in actions_js

        # Stage 3 regressions:
        # 1. O(N) markdown inline parsing context, nested-link guard, in-place stream block patching, lightweight message hash
        markdown_js = js_sources["markdown.js"]
        assert "buildInlineContext" in markdown_js
        assert "firstUnmatchedBacktickPos" in markdown_js
        assert "rangeNoClose" in markdown_js
        assert "inLink" in markdown_js and "ch === \"[\" && !inLink" in markdown_js
        assert "tryPatchTrailingBlockInPlace" in messages_js
        assert "hashTextSampled" in messages_js
        assert "JSON.stringify([" not in messages_js

        # 2. Approval dock memoization + incremental log sources + tail-fingerprint diffing
        assert "lastRenderedApprovalKey" in state_js and "lastRenderedApprovalKey" in views_js
        assert "store.logSources" in state_js and "store.logSources" in modals_js
        assert "findIncrementalTailItems" in modals_js

        # 3. Incremental SSE domain events, transient reconnect backoff, #43 verifier fixes, cancel turn
        assert "SSE_TRANSIENT_BACKOFF_MS" in constants_js and "SSE_TRANSIENT_BACKOFF_MS" in transport_js
        assert "handleSseDisconnect" in transport_js
        assert "applyIncrementalEvent" in state_js and "applyIncrementalEvent" in transport_js
        for ev_name in ("health", "scope", "session_status", "caido_login", "message"):
            assert f'"{ev_name}"' in state_js and f'"{ev_name}"' in transport_js
        assert "const isDefaultUrl = normUrl === defaultUrl;" in flags_js
        assert '!path.startsWith("/api/llm/models")' not in transport_js
        assert 'apiPost("/api/chat/cancel"' in actions_js
        assert "cancelTurnBtn" in views_js and "cancelTurnBtn" in actions_js

        # Stage 4 regressions:
        # 1. Decoupled DOM-free state/flags/security_hints + URL helper deduplication
        assert "dom.js" not in state_js and "els." not in state_js
        assert "isApparmorMissing" in security_hints_js and "getSecurityHint" in security_hints_js
        assert "isSafeHttpUrl" in modals_js and "new URL(" not in modals_js

        # 2. Inertness, WAI-ARIA tabs, inline errors, clear button, scope dirty Save guard, --no-cache build
        assert "syncBackgroundInertness" in modals_js and ".inert =" in modals_js
        assert 'setAttribute("aria-controls"' in modals_js
        assert 'setAttribute("aria-label"' in markdown_js
        assert "isScopeModalDirty()" in modals_js and "scopeSaveBtn" in modals_js
        assert "flagModelClearBtn" in views_js and "flagModelClearBtn" in actions_js
        assert "renderEmptyErrorBanner" in views_js and "mobileErrorDismissedKey" in state_js
        assert "no_cache" in actions_js

        # 3. Assessment ES module parity & unified 512 KiB UTF-8 byte limit
        assessment_js = (WEB_DIR / "assessment.js").read_text(encoding="utf-8")
        assessment_checks_js = (WEB_DIR / "assessment_checks.js").read_text(encoding="utf-8")
        assessment_helpers_js = (WEB_DIR / "modules" / "assessment_helpers.js").read_text(encoding="utf-8")
        assert "export function run" in assessment_checks_js
        assert "QwenAssessmentChecks" not in assessment_checks_js
        assert "utf8ByteLength" in assessment_checks_js and "utf8ByteLength" in assessment_js
        assert "MAX_ARTIFACT_BYTES" in assessment_checks_js and "MAX_ARTIFACT_BYTES" in assessment_js
        assert "THEME_STORAGE_KEY" in utils_js and "initTheme" in assessment_js
        assert "export async function sendAssessment" in assessment_helpers_js
        assert "export async function cancelAssessment" in assessment_helpers_js
        assert "beforeunload" in assessment_js
        assert 'role", error ? "alert" : "status"' in assessment_js

        # 4. P0 Web UI contracts: sidebar assessment tools, approval dock transparency, cancel, SSE/BroadcastChannel sync
        assert "/api/events?token=" not in assessment_js
        assert "assessment_" in utils_js
        assert "nosql_operator" in views_js and "mass_assignment" in views_js
        for ev_name in ("assessment_started", "assessment_finished"):
            assert f'"{ev_name}"' in state_js and f'"{ev_name}"' in transport_js
            assert f'"{ev_name}"' in assessment_js
        assert "BroadcastChannel" in transport_js and "requestAuthTokenFromTabs" in transport_js
        assert "cancelAssessment" in assessment_js and "/api/assessment/cancel" in assessment_helpers_js
        assert "inconclusive" in assessment_helpers_js and "inconclusive" in assessment_js
        assert "assessment_run" in messages_js

        # 5. P1 Web UI contracts: non-destructive forms, in-memory profiles, P1 Approval Dock fields,
        #    OpenAPI/SCOPE endpoints, dedup/retest metadata, and lifted outcomes cap
        assert "MAX_OUTCOMES = 32" in assessment_helpers_js
        assert "outcomes.length > 8" not in assessment_helpers_js
        assert '"active.access-comparison"' in assessment_helpers_js
        assert '"active.function-access"' in assessment_helpers_js
        assert "/api/assessment/catalog" in assessment_helpers_js
        assert "/api/assessment/openapi-parse" in assessment_helpers_js
        assert "/api/scope" in assessment_helpers_js
        assert "buildFindingDedupKey" in assessment_js
        assert "buildFindingRetestMeta" in assessment_js
        assert "roleProfiles" in assessment_js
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

        # 6. P2 Web UI contracts: diagnostics/baseline_vs_probe/OWASP/CWE preservation,
        #    history detail for all statuses, findings filters, and enriched SARIF/HTML exports
        assessment_exports_js = (WEB_DIR / "assessment_exports.js").read_text(encoding="utf-8")
        for sym in ("sanitizeDiagnostics", "baseline_vs_probe", "owasp_api", "cwe"):
            assert sym in assessment_helpers_js
        assert "sanitizeDiagnostics" in assessment_js and "sanitizeDiagnostics" in messages_js
        assert 'result.status === "error" || result.status === "inconclusive"' not in assessment_js
        for filter_id in ("owasp-filter", "source-filter", "status-filter"):
            assert filter_id in assessment_js
        assert "shortDescription" in assessment_exports_js
        assert "checkCount" in assessment_exports_js
        assert "История проверок" in assessment_exports_js

        # 7. P1 audit remediation contracts: bfcache/SSE watchdog, cookieless sync, single-run cancel,
        #    secret clearing in raw/headers, monotonic assessment seq, enriched SARIF 2.1.0 & OpenAPI URL
        app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        assert "pageshow" in assessment_js
        assert "SSE_HEARTBEAT_TIMEOUT_MS" in assessment_js
        assert "setCookielessMode" in transport_js and "setCookielessMode" in assessment_js
        assert "stripSecretsFromRawRequest" in assessment_helpers_js and "stripSecretsFromRawRequest" in assessment_js
        assert "stripSecretsFromCustomHeaders" in assessment_helpers_js and "stripSecretsFromCustomHeaders" in assessment_js
        assert "onAssessmentEvent" in state_js and "onAssessmentEvent" in app_js
        assert "lastAssessmentSeq" in state_js
        assert "partialFingerprints" in assessment_exports_js and "locations" in assessment_exports_js
        assert "resolveEndpointUrl" in assessment_js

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
        ):
            assert f'id="{p1_id}"' in assessment_html, f"Missing #{p1_id} in web/assessment.html"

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
        assert ".assessment-severity-bar" in combined_css

    def test_js_syntax_and_markdown_checks(self):
        """Check JS syntax via node --check and unit tests via node --test (fail if CI=true and node missing)."""
        js_files = sorted(WEB_DIR.rglob("*.js"))
        assert js_files, "No JS files found under web/"
        unit_test_file = REPO_ROOT / "tests" / "test_web_unit.mjs"
        assert unit_test_file.is_file(), "Missing tests/test_web_unit.mjs"

        node = shutil.which("node")
        if not node:
            if os.environ.get("CI") == "true":
                pytest.fail("node is required in CI to run JS syntax and unit tests")
            pytest.skip("node not found in PATH; skipping JS syntax and unit tests")

        for js_file in [*js_files, unit_test_file]:
            text = js_file.read_text(encoding="utf-8")
            assert text.strip(), f"Empty JS file: {js_file}"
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

        unit_proc = subprocess.run([node, "--test", str(unit_test_file)], capture_output=True, text=True, check=False)
        assert unit_proc.returncode == 0, (
            f"node --test {unit_test_file} failed:\n{unit_proc.stdout}\n{unit_proc.stderr}"
        )
