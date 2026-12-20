import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { installMockDom, installWorkbenchElements } from "./web_dom.mjs";
import { flushMicrotasks, waitForCondition } from "./test_helpers.mjs";
import { refreshEls, els } from "../web/modules/dom.js";
import {
  createCodeBlockElement,
  extractThinkBlocks,
  renderInlineMarkdown,
  renderMarkdown,
} from "../web/modules/markdown.js";
import {
  applyIncrementalEvent,
  applyReasoningDelta,
  applyState,
  normalizeSession,
  registerStateCallbacks,
  resetStateCallbacksForTest,
  resetStateStoreForTest,
  store,
} from "../web/modules/state.js";
import {
  computeFlagsDiffState,
  getBaseUrlConfirmationState,
  getLlmKeyMeta,
  hasActiveLlmApiKey,
} from "../web/modules/flags.js";
import {
  getApparmorBannerState,
  getSecurityHint,
  readDockerSecurityContext,
} from "../web/modules/security_hints.js";
import {
  apiGet,
  apiPost,
  buildApiError,
  buildApiHeaders,
  captureCsrfToken,
  connectSSE,
  createSseFrameParser,
  fetchState,
  getAuthToken,
  getCsrfToken,
  initAuthToken,
  isCookielessMode,
  readJsonResponse,
  recoverCookieRejectionAuth,
  registerTransportCallbacks,
  resetTransportStateForTest,
  setCookielessMode,
  setMemoryAuthToken,
  startPolling,
  submitReauthToken,
  verifyCookieRejection,
} from "../web/modules/transport.js";
import {
  flushStreamingUpdates,
  handleAssistantDelta,
  handleReasoningDelta,
  registerMessageCallbacks,
  renderMessages,
} from "../web/modules/messages.js";
import {
  appendLogToLogsModal,
  closeModal,
  closeMobileSidebar,
  getOpenNativeDialog,
  getTopOpenModal,
  handleOverlayFocusTrap,
  hasOpenModal,
  initSidebarResponsiveness,
  isMobileBrowserOverlayOpen,
  isScopeModalDirty,
  openModal,
  openMobileSidebar,
  openScopeModal,
  renderLogsModal,
  resetModalStateForTest,
  syncBackgroundInertness,
  syncScopeOriginalContent,
} from "../web/modules/modals.js";
import {
  formatBytes,
  formatRuPlural,
  formatTimestamp,
  getToolCategory,
  initTheme,
  parseArguments,
  toggleTheme,
} from "../web/modules/utils.js";
import {
  renderAll,
  renderApprovalDock,
  renderAuthBanner,
  renderComposer,
  renderEmptyErrorBanner,
  renderFlags,
  renderHeader,
  renderHealth,
  renderMcpTools,
  renderPhaseBanner,
  renderScopeCard,
  renderSessionAndBudget,
  syncFlagsInputs,
} from "../web/modules/views.js";
import {
  bindEvents,
  collectFlagsPayload,
  handleBuildImage,
  handleCancelTurn,
  handleComposerBypassClick,
  handleComposerSubmit,
  handleContinueTurn,
  handleGlobalKeydown,
  handleLlmKeyClear,
  handleLlmKeySave,
  handleRefreshModels,
  handleRetryPrompt,
  handleSessionStart,
  sendChatPrompt,
  switchDraftProvider,
} from "../web/modules/actions.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "../web/assessment_checks.js";
import { toHtml, toSarif } from "../web/assessment_exports.js";
import {
  ACTIVE_SCENARIOS,
  API_CHECKS,
  DISALLOWED_CUSTOM_HEADERS,
  MAX_CHECKS,
  MAX_OUTCOMES,
  RETEST_SCENARIOS,
  applyAssessmentCatalog,
  buildAccessPayload,
  buildActivePayload,
  buildApiPayload,
  buildFindingDedupKey,
  cancelAssessment,
  checkedReport,
  getRetestScenario,
  initAssessmentPage,
  parseCustomHeadersInput,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
  sanitizeNonSecretUrl,
  sarifFindings,
  sendAssessment,
  teardownAssessmentPageForTest,
} from "../web/assessment.js";
import {
  renderAssessmentReportView,
} from "../web/modules/assessment_renderers.js";
import {
  MAX_ASSETS,
  MAX_FINDINGS,
  MAX_REPORT_BYTES,
  buildAssessmentHandoffUrl,
  extractUrlFromRawRequest,
  filterAssessmentFindings,
  findMatchingAsset,
  formatAssessmentProgressText,
  matchesFindingTextQuery,
  normalizeChatAssessmentEvent,
  parseOpenApiSpecRequest,
  readJsonFile,
  sanitizeNonSecretPath,
  sanitizeSpecSummary,
  stripSecretsFromCustomHeaders,
  stripSecretsFromRawRequest,
} from "../web/modules/assessment_helpers.js";
import {
  DEFAULT_STATE,
  MAX_LOGS,
  THEME_STORAGE_KEY,
  TOKEN_STORAGE_KEY,
  VALID_LLM_PROVIDERS,
  normalizeProvider,
} from "../web/modules/constants.js";

function installAssessmentDom(env) {
  const ids = [
    ["assessment-theme-toggle", "button"],
    ["assessment-auth-banner", "section", { hidden: true }],
    ["assessment-auth-title", "strong", {}, "assessment-auth-banner"],
    ["assessment-auth-detail", "p", {}, "assessment-auth-banner"],
    ["assessment-reauth-form", "form", {}, "assessment-auth-banner"],
    ["assessment-reauth-token-input", "input", { type: "password" }, "assessment-reauth-form"],
    ["assessment-reauth-submit", "button", {}, "assessment-reauth-form"],
    ["assessment-import-chat", "button"],
    ["assessment-open-report", "button"],
    ["assessment-report-file", "input", { type: "file" }],
    ["assessment-export", "button"],
    ["assessment-export-sarif", "button"],
    ["assessment-export-html", "button"],
    ["assessment-reset-draft", "button"],
    ["assessment-report-message", "p"],
    ["assessment-sync-message", "p"],
    ["assessment-connection", "div", { hidden: true }],
    ["assessment-connection-status", "span", {}, "assessment-connection"],
    ["assessment-reconnect", "button", { hidden: true }, "assessment-connection"],
    ["assessment-busy-note", "p", { hidden: true }],
    ["assessment-progress-wrap", "div", { hidden: true }],
    ["assessment-progress-text", "span", {}, "assessment-progress-wrap"],
    ["assessment-progress-bar", "progress", { value: 0, max: 1 }, "assessment-progress-wrap"],
    ["assessment-scope-viewer", "details"],
    ["assessment-scope-refresh", "button", {}, "assessment-scope-viewer"],
    ["assessment-scope-dirty-hint", "span", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-viewer-message", "p", {}, "assessment-scope-viewer"],
    ["assessment-scope-targets", "ul", {}, "assessment-scope-viewer"],
    ["assessment-scope-mutations-wrap", "div", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-mutations", "ul", {}, "assessment-scope-mutations-wrap"],
    ["assessment-scope-private-wrap", "div", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-private", "ul", {}, "assessment-scope-private-wrap"],
    ["assessment-scope-raw", "pre", {}, "assessment-scope-viewer"],
    ["assessment-credentials-panel", "section"],
    ["assessment-profiles-status", "span", {}, "assessment-credentials-panel"],
    ["assessment-clear-secrets", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-role", "select", { value: "admin" }, "assessment-credentials-panel"],
    ["assessment-profile-auth", "input", { type: "password" }, "assessment-credentials-panel"],
    ["assessment-profile-cookie", "input", { type: "password" }, "assessment-credentials-panel"],
    ["assessment-profile-save", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-single", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-owner", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-other", "button", {}, "assessment-credentials-panel"],
    ["assessment-auto-clear-secrets", "input", { type: "checkbox" }, "assessment-credentials-panel"],
    ["assessment-profile-message", "p", {}, "assessment-credentials-panel"],
    ["assessment-openapi-panel", "details"],
    ["assessment-openapi-spec", "textarea", {}, "assessment-openapi-panel"],
    ["assessment-openapi-file", "input", { type: "file" }, "assessment-openapi-panel"],
    ["assessment-openapi-url", "input", { type: "url" }, "assessment-openapi-panel"],
    ["assessment-openapi-base-url", "input", { type: "url" }, "assessment-openapi-panel"],
    ["assessment-openapi-parse", "button", {}, "assessment-openapi-panel"],
    ["assessment-openapi-conflict", "div", { hidden: true }, "assessment-openapi-panel"],
    ["assessment-openapi-clear-spec", "button", {}, "assessment-openapi-conflict"],
    ["assessment-openapi-clear-url", "button", {}, "assessment-openapi-conflict"],
    ["assessment-openapi-message", "p", {}, "assessment-openapi-panel"],
    ["assessment-openapi-results", "div", { hidden: true }, "assessment-openapi-panel"],
    ["assessment-openapi-endpoint", "select", {}, "assessment-openapi-results"],
    ["assessment-openapi-endpoint-info", "p", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-api", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-active", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-access", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-select-all", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-select-get", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-select-none", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-add-queue", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-batch-list", "div", {}, "assessment-openapi-results"],
    ["assessment-replay-panel", "section"],
    ["assessment-replay-baseline-status", "span", {}, "assessment-replay-panel"],
    ["assessment-replay-form", "form", {}, "assessment-replay-panel"],
    ["assessment-replay-fields", "fieldset", {}, "assessment-replay-form"],
    ["assessment-replay-method", "select", { value: "GET" }, "assessment-replay-fields"],
    ["assessment-replay-url", "input", { type: "url" }, "assessment-replay-fields"],
    ["assessment-replay-use-profile", "button", {}, "assessment-replay-fields"],
    ["assessment-replay-authorization", "input", { type: "password" }, "assessment-replay-fields"],
    ["assessment-replay-cookie", "input", { type: "password" }, "assessment-replay-fields"],
    ["assessment-replay-headers", "textarea", {}, "assessment-replay-fields"],
    ["assessment-replay-body", "textarea", {}, "assessment-replay-fields"],
    ["assessment-replay-raw", "textarea", {}, "assessment-replay-fields"],
    ["assessment-replay-redirects", "input", { type: "checkbox" }, "assessment-replay-fields"],
    ["assessment-replay-send", "button", { type: "submit" }, "assessment-replay-fields"],
    ["assessment-replay-save-baseline", "button", { disabled: true }, "assessment-replay-fields"],
    ["assessment-replay-clear-baseline", "button", { hidden: true }, "assessment-replay-fields"],
    ["assessment-replay-add-finding", "button", { disabled: true }, "assessment-replay-fields"],
    ["assessment-replay-message", "p", {}, "assessment-replay-panel"],
    ["assessment-replay-result", "div", { hidden: true }, "assessment-replay-panel"],
    ["assessment-asset-form", "form"],
    ["assessment-asset-name", "input", { type: "text" }, "assessment-asset-form"],
    ["assessment-asset-scope", "textarea", {}, "assessment-asset-form"],
    ["assessment-asset", "select"],
    ["assessment-rename-asset", "button"],
    ["assessment-delete-asset", "button"],
    ["assessment-scope-note", "p"],
    ["assessment-scope-message", "p"],
    ["assessment-check-form", "form"],
    ["assessment-check-fields", "fieldset", {}, "assessment-check-form"],
    ["assessment-kind", "select", { value: "http" }, "assessment-check-fields"],
    ["assessment-format", "p", {}, "assessment-check-fields"],
    ["assessment-artifact", "textarea", {}, "assessment-check-fields"],
    ["assessment-artifact-file", "input", { type: "file" }, "assessment-check-fields"],
    ["assessment-check-submit", "button", { type: "submit" }, "assessment-check-fields"],
    ["assessment-check-message", "p"],
    ["assessment-active-form", "form"],
    ["assessment-active-fields", "fieldset", {}, "assessment-active-form"],
    ["assessment-active-url", "input", { type: "url" }, "assessment-active-fields"],
    ["assessment-active-parameter", "input", { type: "text" }, "assessment-active-fields"],
    ["assessment-active-method", "select", { value: "GET:query" }, "assessment-active-fields"],
    ["assessment-active-body", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-raw", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-authorization", "input", { type: "password" }, "assessment-active-fields"],
    ["assessment-active-cookie", "input", { type: "password" }, "assessment-active-fields"],
    ["assessment-active-delay", "input", { type: "number", value: "250" }, "assessment-active-fields"],
    ["assessment-preset-select", "select", {}, "assessment-active-fields"],
    ["assessment-preset-apply", "button", {}, "assessment-active-fields"],
    ["assessment-preset-delete", "button", {}, "assessment-active-fields"],
    ["assessment-preset-name", "input", { type: "text" }, "assessment-active-fields"],
    ["assessment-preset-save", "button", {}, "assessment-active-fields"],
    ["assessment-active-queue", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-start-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-pause-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-resume-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-cancel", "button", { type: "button", disabled: true }, "assessment-active-fields"],
    ["assessment-active-cancel-queue", "button", { disabled: true }, "assessment-active-fields"],
    ["assessment-active-retry-failed", "button", { disabled: true }, "assessment-active-fields"],
    ["assessment-active-queue-status", "ol", { hidden: true }, "assessment-active-fields"],
    ["assessment-active-message", "p"],
    ["assessment-active-results", "ol"],
    ["assessment-scan-panel", "section"],
    ["assessment-scan-form", "form", {}, "assessment-scan-panel"],
    ["assessment-scan-fields", "fieldset", {}, "assessment-scan-form"],
    ["assessment-scan-tool", "select", { value: "auto" }, "assessment-scan-fields"],
    ["assessment-scan-content", "textarea", {}, "assessment-scan-fields"],
    ["assessment-scan-file", "input", { type: "file" }, "assessment-scan-fields"],
    ["assessment-scan-submit", "button", { type: "submit", disabled: true }, "assessment-scan-fields"],
    ["assessment-scan-message", "p", {}, "assessment-scan-panel"],
    ["assessment-access-form", "form"],
    ["assessment-access-fields", "fieldset", {}, "assessment-access-form"],
    ["assessment-access-kind", "select", { value: "object" }, "assessment-access-fields"],
    ["assessment-access-method", "select", { value: "GET" }, "assessment-access-fields"],
    ["assessment-access-url", "input", { type: "url" }, "assessment-access-fields"],
    ["assessment-access-other-url", "input", { type: "url" }, "assessment-access-fields"],
    ["assessment-access-body", "textarea", {}, "assessment-access-fields"],
    ["assessment-access-raw", "textarea", {}, "assessment-access-fields"],
    ["assessment-access-owner-auth", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-owner-cookie", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-other-auth", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-other-cookie", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-include-unauth", "input", { type: "checkbox" }, "assessment-access-fields"],
    ["assessment-access-delay", "input", { type: "number", value: "250" }, "assessment-access-fields"],
    ["assessment-access-cancel", "button", { type: "button", disabled: true }, "assessment-access-fields"],
    ["assessment-access-message", "p"],
    ["assessment-access-results", "ol"],
    ["assessment-api-form", "form"],
    ["assessment-api-fields", "fieldset", {}, "assessment-api-form"],
    ["assessment-api-url", "input", { type: "url" }, "assessment-api-fields"],
    ["assessment-api-method", "select", { value: "GET" }, "assessment-api-fields"],
    ["assessment-api-authorization", "input", { type: "password" }, "assessment-api-fields"],
    ["assessment-api-cookie", "input", { type: "password" }, "assessment-api-fields"],
    ["assessment-api-headers", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-raw", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-checks-box", "fieldset", {}, "assessment-api-fields"],
    ["assessment-api-hints", "p", {}, "assessment-api-fields"],
    ["assessment-api-json-body", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-field", "input", { type: "text" }, "assessment-api-fields"],
    ["assessment-api-readback-url", "input", { type: "url" }, "assessment-api-fields"],
    ["assessment-api-delay", "input", { type: "number", value: "250" }, "assessment-api-fields"],
    ["assessment-api-cancel", "button", { type: "button", disabled: true }, "assessment-api-fields"],
    ["assessment-api-message", "p"],
    ["assessment-api-results", "ol"],
    ["assessment-import", "button"],
    ["assessment-sarif-file", "input", { type: "file" }],
    ["assessment-import-message", "p"],
    ["assessment-manual", "details"],
    ["assessment-finding-form", "form", {}, "assessment-manual"],
    ["assessment-finding-title", "input", {}, "assessment-finding-form"],
    ["assessment-finding-severity", "select", { value: "medium" }, "assessment-finding-form"],
    ["assessment-finding-owasp", "select", { value: "" }, "assessment-finding-form"],
    ["assessment-finding-cwe", "input", { type: "text" }, "assessment-finding-form"],
    ["assessment-finding-evidence", "textarea", {}, "assessment-finding-form"],
    ["assessment-finding-recommendation", "textarea", {}, "assessment-finding-form"],
    ["assessment-finding-submit", "button", { type: "submit" }, "assessment-finding-form"],
    ["assessment-manual-message", "p"],
    ["assessment-severity-bar", "div"],
    ["assessment-severity-summary", "div"],
    ["assessment-severity-filter", "select", { value: "all" }],
    ["assessment-owasp-filter", "select", { value: "all" }],
    ["assessment-source-filter", "select", { value: "all" }],
    ["assessment-status-filter", "select", { value: "all" }],
    ["assessment-search-filter", "input", { type: "search", value: "" }, "assessment-severity-bar"],
    ["assessment-visible-count", "span", {}, "assessment-severity-bar"],
    ["assessment-bulk-status", "select", { value: "open" }, "assessment-severity-bar"],
    ["assessment-bulk-apply", "button", {}, "assessment-severity-bar"],
    ["assessment-bulk-delete", "button", {}, "assessment-severity-bar"],
    ["assessment-findings-empty", "p"],
    ["assessment-findings", "ol"],
    ["assessment-history-empty", "p"],
    ["assessment-history", "ol"],
  ];
  for (const [id, tag, opts = {}, parentId = null] of ids) {
    const parent = parentId ? env.byId.get(parentId) || env.doc.body : env.doc.body;
    env.registerEl(id, tag, parent, opts);
  }

  const activeFields = env.byId.get("assessment-active-fields");
  const activeSubmit = env.doc.createElement("button");
  activeSubmit.type = "submit";
  activeFields.appendChild(activeSubmit);

  for (const scenario of [
    "headers",
    "cors",
    "reflection",
    "redirect",
    "sql_error",
    "header_injection",
    "template",
    "trace",
  ]) {
    const cb = env.doc.createElement("input");
    cb.type = "checkbox";
    cb.name = "scenario";
    cb.setAttribute("name", "scenario");
    cb.value = scenario;
    cb.checked = scenario === "headers";
    activeFields.appendChild(cb);
  }

  const accessSubmit = env.doc.createElement("button");
  accessSubmit.type = "submit";
  env.byId.get("assessment-access-fields").appendChild(accessSubmit);

  const activeMethodSelect = env.byId.get("assessment-active-method");
  for (const val of [
    "GET:query",
    "POST:form",
    "POST:json",
    "PUT:form",
    "PUT:json",
    "PATCH:form",
    "PATCH:json",
    "DELETE:query",
    "DELETE:json",
  ]) {
    activeMethodSelect.appendChild(new globalThis.Option(val, val));
  }

  const apiChecksBox = env.byId.get("assessment-api-checks-box");
  const apiFields = env.byId.get("assessment-api-fields");
  const apiSubmit = env.doc.createElement("button");
  apiSubmit.type = "submit";
  apiFields.appendChild(apiSubmit);
  for (const apiCheck of [
    "json_exposure",
    "graphql_schema",
    "jwt_none",
    "nosql_operator",
    "mass_assignment",
    "rate_limit",
    "ssrf_probe",
    "openapi_inventory",
  ]) {
    const cb = env.doc.createElement("input");
    cb.type = "checkbox";
    cb.name = "api-check";
    cb.setAttribute("name", "api-check");
    cb.value = apiCheck;
    apiChecksBox.appendChild(cb);
  }
}

describe("assessment_exports.js", () => {
  it("exports SARIF 2.1.0 and escapes untrusted HTML evidence", () => {
    const report = {
      assets: [{ id: "asset", name: "<target>", scope: "scope" }],
      findings: [{ assetId: "asset", rule: "active.reflection", severity: "medium",
        status: "open", title: "<script>alert(1)</script>", evidence: "<img src=x onerror=alert(1)>",
        recommendation: "escape & validate" }],
    };
    const sarif = toSarif(report);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results[0].ruleId, "active.reflection");
    assert.equal(sarif.runs[0].results[0].properties.asset, "<target>");
    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
    assert.ok(!html.includes("<script>"));
  });

  it("enriches SARIF rule descriptors/check history and escapes all P2 HTML fields against XSS", () => {
    const report = {
      assets: [{ id: "a1", name: "https://api.example.org", scope: "scoped <b>api</b>" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          status: "open",
          title: "BOPLA <svg onload=alert(1)>",
          evidence: "PATCH /api/users: role accepted",
          recommendation: "Allowlist fields",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "PATCH",
          target_url: "https://user:pass@api.example.org/api/users?token=secret123&page=1",
        },
        {
          id: "f2",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          status: "verified",
          title: "BOPLA duplicate rule",
          evidence: "PUT /api/profile",
          recommendation: "Allowlist fields",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "PUT",
          target_url: "https://api.example.org/api/profile",
        },
        {
          id: "f3",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          status: "open",
          title: "Manual XSS tag check",
          evidence: "Manual note",
          recommendation: "Fix",
          owasp_api: 'API8:2023<img src=x onerror="alert(2)">',
          cwe: "CWE-79<script>bad()</script>",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:30:00.000Z",
          count: 1,
          method: "PATCH",
          summary: "https://api.example.org/api/users; <script>bad</script>",
          spec_summary: {
            title: "Shop <script>API</script>",
            api_version: "1.0",
            endpoint_count: 4,
          },
          comparison: [
            {
              role: "<owner>",
              method: "GET",
              url: "https://api.example.org/api/orders/1?api_key=leak",
              status: 200,
              bytes: 64,
              sha256: "abcdef1234567890",
            },
          ],
          outcomes: [
            {
              scenario: "mass_assignment",
              status: "clear",
              detail: "Поля отклонены <img src=x onerror=alert(3)>",
              diagnostics: {
                method: "PATCH",
                path: "/api/users?<script>=1",
                status: 400,
                content_type: "application/json<script>",
                bytes: 48,
                duration_ms: 12,
                owasp_api: "API3:2023",
                cwe: "CWE-915",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 120,
                  probe_status: 400,
                  probe_bytes: 48,
                  added_keys: ["<xss_key>"],
                  removed_keys: ["old_key"],
                  changed_keys: ["status"],
                },
              },
            },
          ],
        },
      ],
    };

    const sarif = toSarif(report);
    const rules = sarif.runs[0].tool.driver.rules;
    assert.equal(rules.length, 2);
    assert.equal(rules[0].id, "api.mass-assignment");
    assert.equal(rules[0].shortDescription.text, "BOPLA <svg onload=alert(1)>");
    assert.deepEqual(rules[0].properties.tags, ["API3:2023", "CWE-915"]);

    const res0 = sarif.runs[0].results[0];
    assert.equal(res0.properties.owasp_api, "API3:2023");
    assert.equal(res0.properties.cwe, "CWE-915");
    assert.equal(res0.properties.source, "active");
    assert.equal(res0.properties.method, "PATCH");
    assert.equal(res0.properties.status, "open");
    assert.equal(res0.properties.target_url, "https://api.example.org/api/users?token=%5BREDACTED%5D&page=1");
    assert.equal(JSON.stringify(sarif).includes("secret123"), false);
    assert.equal(JSON.stringify(sarif).includes("user:pass"), false);

    assert.equal(sarif.runs[0].properties.checkCount, 1);
    assert.equal(sarif.runs[0].properties.findingCount, 3);
    assert.equal(sarif.runs[0].properties.checks[0].method, "PATCH");
    assert.equal(sarif.runs[0].properties.checks[0].outcomes[0].diagnostics.status, 400);
    assert.equal(sarif.runs[0].properties.checks[0].comparison[0].url, "https://api.example.org/api/orders/1?api_key=%5BREDACTED%5D");

    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.match(html, /Активов: 1 · Находок: 3 · Проверок: 1/);
    assert.match(html, /По критичности:/);
    assert.ok(html.includes("История проверок (1)"));
    assert.equal(html.includes("2026-12-06T12:00:00.000Z"), false);
    assert.ok(html.includes("API3:2023"));
    assert.ok(html.includes("CWE-915"));
    assert.ok(html.includes("Поля отклонены"));
    assert.ok(html.includes("12 мс"));
    assert.ok(html.includes("48 Б"));
    assert.ok(html.includes("abcdef123456"));
    // XSS payload must never appear unescaped in HTML output
    assert.ok(!html.includes("<script>"));
    assert.ok(!html.includes("<svg"));
    assert.ok(!html.includes("<img"));
    assert.ok(!html.includes("<owner>"));
    assert.ok(!html.includes("<xss_key>"));
    assert.ok(html.includes("&lt;svg onload=alert(1)&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;"));
    assert.ok(html.includes("&lt;script&gt;bad()&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(3)&gt;"));
    assert.ok(html.includes("&lt;xss_key&gt;"));
    assert.ok(!html.includes("secret123"));
    assert.ok(!html.includes("api_key=leak"));
  });

  it("toSarif handles null/malformed reports, consistent UNKNOWN rule fallback, locations, partialFingerprints, and sarifFindings round-trip", () => {
    const emptySarif = toSarif(null);
    assert.equal(emptySarif.version, "2.1.0");
    assert.deepEqual(emptySarif.runs[0].tool.driver.rules, []);
    assert.deepEqual(emptySarif.runs[0].results, []);
    assert.equal(emptySarif.runs[0].properties.checkCount, 0);
    assert.equal(emptySarif.runs[0].properties.findingCount, 0);

    const malformed = {
      version: 1,
      assets: [{ id: "a1", name: "https://api.example.org", scope: "" }],
      findings: [
        null,
        "not-an-object",
        {
          id: "f-min",
          assetId: "a1",
          source: "active",
          rule: "   ",
          severity: "high",
          title: "",
          evidence: "",
          recommendation: "Enforce strict auth checks",
          target_url: "https://api.example.org/v1/admin?token=secret-tok&role=admin",
          method: "post",
          status: "open",
        },
      ],
      checks: [],
    };
    const sarif = toSarif(malformed);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
    assert.equal(sarif.runs[0].tool.driver.rules[0].id, "UNKNOWN");
    assert.equal(sarif.runs[0].results.length, 1);

    const res = sarif.runs[0].results[0];
    assert.equal(res.ruleId, "UNKNOWN");
    assert.equal(res.level, "error");
    assert.equal(res.message.text.includes("undefined"), false);
    assert.equal(res.locations[0].physicalLocation.artifactLocation.uri, "https://api.example.org/v1/admin?token=%5BREDACTED%5D&role=admin");
    assert.equal(res.locations[0].logicalLocations[0].name, "https://api.example.org");
    assert.equal(res.locations[0].logicalLocations[0].kind, "asset");
    assert.ok(typeof res.partialFingerprints?.["qwenAssessment/v1"] === "string" && res.partialFingerprints["qwenAssessment/v1"].length > 0);
    assert.equal(res.properties.severity, "high");

    const parsed = sarifFindings(sarif);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].rule, "UNKNOWN");
    assert.equal(parsed[0].severity, "high");
    assert.equal(parsed[0].recommendation, "Enforce strict auth checks");
    assert.equal(parsed[0].method, "POST");
    assert.equal(parsed[0].target_url, "https://api.example.org/v1/admin?token=%5BREDACTED%5D&role=admin");
  });

  it("blocks javascript: and data: URLs across toSarif and toHtml exports", () => {
    const report = {
      assets: [{ id: "a1", name: "javascript:alert(1)", scope: "scope" }],
      findings: [
        {
          id: "f-js",
          assetId: "a1",
          source: "active",
          rule: "active.redirect",
          severity: "high",
          status: "open",
          title: "Open Redirect",
          evidence: "Dangerous Location header",
          recommendation: "Validate redirect URI",
          target_url: "javascript:alert(2)",
        },
        {
          id: "f-data",
          assetId: "a1",
          source: "active",
          rule: "active.reflection",
          severity: "medium",
          status: "open",
          title: "Data URI",
          evidence: "payload",
          recommendation: "Reject data:",
          target_url: "data:text/html,<script>alert(3)</script>",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
          comparison: [
            { role: "owner", method: "GET", url: "javascript:alert(4)", status: 200, bytes: 10, sha256: "abc" },
          ],
          spec_summary: {
            format: "openapi3",
            server_urls: ["javascript:alert(5)", "https://api.example.org/v1?token=secret99"],
          },
          outcomes: [],
        },
      ],
    };

    const sarif = toSarif(report);
    const resJs = sarif.runs[0].results[0];
    const resData = sarif.runs[0].results[1];
    assert.equal(resJs.properties.target_url, undefined);
    assert.equal(resData.properties.target_url, undefined);
    assert.ok(resJs.locations[0].physicalLocation.artifactLocation.uri.startsWith("asset://"));
    assert.ok(resData.locations[0].physicalLocation.artifactLocation.uri.startsWith("asset://"));
    assert.equal(sarif.runs[0].properties.checks[0].comparison[0].url, undefined);
    assert.deepEqual(
      sarif.runs[0].properties.checks[0].spec_summary.server_urls,
      ["https://api.example.org/v1?token=%5BREDACTED%5D"]
    );
    const sarifJson = JSON.stringify(sarif);
    assert.equal(sarifJson.includes("secret99"), false);

    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.equal(html.includes("<a "), false);
    assert.equal(html.includes("href="), false);
    assert.equal(html.includes("javascript:alert(2)"), false);
    assert.equal(html.includes("javascript:alert(4)"), false);
    assert.equal(html.includes("javascript:alert(5)"), false);
    assert.equal(html.includes("data:text/html"), false);
    assert.equal(html.includes("<script"), false);
    assert.equal(html.includes("secret99"), false);
  });

  it("uses assessment://target fallback for malformed https asset names in toSarif", () => {
    const sarif = toSarif({
      version: 1,
      assets: [{ id: "a1", name: "https://bad host/app?token=leak", scope: "" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          rule: "active.headers",
          severity: "low",
          title: "Missing header",
          evidence: "GET /",
          recommendation: "Add header",
          status: "open",
        },
      ],
      checks: [],
    });
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.equal(uri, "assessment://target");
  });
});

describe("markdown.js", () => {
  let domEnv;

  beforeEach(() => {
    domEnv = installMockDom();
  });

  afterEach(() => {
    domEnv.restore();
  });

  it("renders valid code span before trailing unmatched backtick (#54 bugfix)", () => {
    const host = globalThis.document.createElement("p");
    renderInlineMarkdown("`ok` trailing `", host);
    const codes = host.querySelectorAll("code");
    assert.equal(codes.length, 1);
    assert.equal(codes[0].textContent, "ok");
    assert.equal(host.textContent, "ok trailing `");
  });

  it("skips valid code spans inside emphasis when a trailing backtick is unmatched", () => {
    const host = globalThis.document.createElement("p");
    renderInlineMarkdown("*`ok` trailing `*", host);
    const ems = host.querySelectorAll("em");
    const codes = host.querySelectorAll("code");
    assert.equal(ems.length, 1);
    assert.equal(codes.length, 1);
    assert.equal(codes[0].textContent, "ok");
  });

  it("prevents nested <a> tags inside markdown link labels and blocks javascript: URLs", () => {
    const root = renderMarkdown(
      "[outer [inner](https://inner.example) text](https://outer.example) and [bad](javascript:alert(1))"
    );
    const links = root.querySelectorAll("a");
    assert.equal(links.length, 1);
    assert.equal(links[0].href, "https://outer.example");
    assert.equal(links[0].querySelectorAll("a").length, 0);
    assert.ok(root.textContent.includes("[bad](javascript:alert(1))"));
  });

  it("handles huge unmatched emphasis and backticks in O(N) time", () => {
    const hostile = `${"*a `ok` ".repeat(100)}${"* ".repeat(15000)}${"`".repeat(15000)}`;
    const t0 = performance.now();
    const out = renderMarkdown(hostile);
    const elapsedMs = performance.now() - t0;
    assert.ok(out.children.length >= 1);
    assert.ok(elapsedMs < 1000, `Expected O(N) markdown parse < 1000ms, got ${elapsedMs.toFixed(1)}ms`);
  });

  it("sets aria-label on code block copy buttons and preserves Python dunders", () => {
    const block = createCodeBlockElement("python", "print(1)");
    const buttons = block.querySelectorAll("button");
    assert.equal(buttons.length, 1);
    assert.equal(buttons[0].getAttribute("aria-label"), "Копировать код (python)");

    const p = globalThis.document.createElement("p");
    renderInlineMarkdown("obj.__init__() and __name__", p);
    assert.equal(p.querySelectorAll("strong").length, 0);
  });

  it("extractThinkBlocks folds closed/unclosed <think> tags while ignoring code spans and fences", () => {
    const basic = extractThinkBlocks("<think>step 1\nstep 2</think>\n\nFinal answer");
    assert.equal(basic.reasoning, "step 1\nstep 2");
    assert.equal(basic.content, "Final answer");
    assert.equal(basic.isThinkingOpen, false);

    const open = extractThinkBlocks("<think>still reasoning...");
    assert.equal(open.reasoning, "still reasoning...");
    assert.equal(open.content, "");
    assert.equal(open.isThinkingOpen, true);

    const codeOnly = extractThinkBlocks(
      "Use `<think>inline</think>` and:\n```xml\n<think>fenced</think>\n```\nDone"
    );
    assert.equal(codeOnly.reasoning, "");
    assert.match(codeOnly.content, /<think>inline<\/think>/);
    assert.match(codeOnly.content, /<think>fenced<\/think>/);
    assert.equal(codeOnly.isThinkingOpen, false);

    const notThink = extractThinkBlocks("<thinking>stay</thinking>");
    assert.equal(notThink.reasoning, "");
    assert.equal(notThink.content, "<thinking>stay</thinking>");

    const xss = extractThinkBlocks("<think><script>alert(1)</script></think>\n<img src=x onerror=alert(2)>");
    assert.equal(xss.reasoning, "<script>alert(1)</script>");
    const rendered = renderMarkdown(xss.content);
    assert.equal(rendered.querySelectorAll("img").length, 0);
    assert.ok(rendered.textContent.includes("<img src=x onerror=alert(2)>"));
  });

  it("preserves <ol start> numbering and indented fenced code blocks inside list items", () => {
    const md = [
      "3. Third step",
      "  ```js",
      "  const x = 3;",
      "  ```",
      "4. Fourth step",
    ].join("\n");
    const rendered = renderMarkdown(md);
    const ol = rendered.querySelector("ol");
    assert.ok(ol);
    assert.equal(ol.getAttribute("start"), "3");
    const items = ol.querySelectorAll("li");
    assert.equal(items.length, 2);
    assert.match(items[0].textContent, /Third step/);
    const code = items[0].querySelector("pre")?.querySelector("code");
    assert.ok(code);
    assert.equal(code.textContent, "const x = 3;");
    assert.match(items[1].textContent, /Fourth step/);
  });
});

describe("state.js, flags.js & security_hints.js", () => {
  beforeEach(() => {
    resetStateCallbacksForTest();
    resetStateStoreForTest();
  });

  afterEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
  });

  it("applyState enforces monotonic state_seq and initializes flags safely", () => {
    assert.equal(store.draftFlags.bypass_permissions, false);
    assert.equal(store.initialStateLoaded, false);

    const applied = applyState({
      state_seq: 5,
      session: {
        status: "running",
        phase: "idle",
        flags: { provider: "aimlapi", model: "qwen", bypass_permissions: false },
      },
      logs: [{ seq: 1, ts: "12:00:00", source: "server", text: "boot" }],
    });
    assert.equal(applied, true);
    assert.equal(store.initialStateLoaded, true);
    assert.equal(store.lastStateSeq, 5);
    assert.equal(store.draftFlags.provider, "aimlapi");
    assert.equal(store.state.session.history_limit, 768000);

    const stale = applyState({ state_seq: 4, session: { status: "stopped" } });
    assert.equal(stale, false);
    assert.equal(store.state.session.status, "running");
  });

  it("applyIncrementalEvent updates health, scope, and reconciles active streaming message", () => {
    applyState({
      state_seq: 10,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "__stream_active__", role: "assistant", content: "par", streaming: true }],
    });

    assert.equal(
      applyIncrementalEvent("scope", { state_seq: 11, scope: { content: "example.com" } }),
      true
    );
    assert.equal(store.state.scope.content, "example.com");

    assert.equal(
      applyIncrementalEvent("message", {
        state_seq: 12,
        message: { id: "m-1", role: "assistant", content: "partial final", streaming: false },
        session: { status: "running", phase: "idle" },
      }),
      true
    );
    assert.equal(store.state.messages.length, 1);
    assert.equal(store.state.messages[0].id, "m-1");
    assert.equal(store.state.messages[0].content, "partial final");
    assert.equal(store.state.session.phase, "idle");
  });

  it("applyIncrementalEvent tracks assessment_started and assessment_finished events", () => {
    const seenEvents = [];
    registerStateCallbacks({
      onAssessmentEvent: (evName, payload) => seenEvents.push({ evName, payload }),
    });
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        run_id: "run-1",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/items",
        status: "running",
      }),
      true
    );
    assert.equal(store.activeAssessment?.run_id, "run-1");

    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        run_id: "run-1",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/items",
        results: [{ scenario: "jwt_none", status: "inconclusive", detail: "HTTP 401" }],
        findings: [],
        requests: 1,
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment, null);
    assert.equal(store.lastAssessmentEvent?.event, "assessment_finished");
    assert.equal(seenEvents.length, 2);
  });

  it("applyIncrementalEvent enforces monotonic lastAssessmentSeq independently of lastStateSeq and clears on mismatched or missing run_id", () => {
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        state_seq: 10,
        run_id: "run-10",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/orders",
        status: "running",
      }),
      true
    );
    assert.equal(store.lastAssessmentSeq, 10);
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // Stale assessment event with smaller state_seq is rejected
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        state_seq: 9,
        run_id: "run-9",
        source: "chat",
        mode: "http",
        url: "https://staging.example.org/stale",
        status: "running",
      }),
      false
    );
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // Independent chat state_seq below lastAssessmentSeq is still accepted
    assert.equal(
      applyState({
        state_seq: 5,
        session: { status: "running", phase: "running_tool" },
        messages: [],
      }),
      true
    );
    assert.equal(store.lastStateSeq, 5);

    // assessment_finished for a different run_id must not clear activeAssessment for run-10
    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        state_seq: 11,
        run_id: "other-run",
        source: "chat",
        mode: "api",
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // assessment_finished without run_id clears activeAssessment cleanly
    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        state_seq: 12,
        source: "chat",
        mode: "api",
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment, null);
  });

  it("preserveActiveStreamDeltas keeps longer active streamed content across stale snapshot polls", () => {
    applyState({
      state_seq: 1,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "m-stream", role: "assistant", content: "Hello world longer delta", streaming: true }],
    });

    const applied = applyState({
      state_seq: 2,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "m-stream", role: "assistant", content: "Hello", streaming: true }],
    });
    assert.equal(applied, true);
    assert.equal(store.state.messages[0].content, "Hello world longer delta");
    assert.ok(store.pendingStreamMessageIds.has("m-stream"));
  });

  it("getBaseUrlConfirmationState distinguishes default, server, and custom URLs", () => {
    applyState({
      state_seq: 1,
      session: {
        status: "stopped",
        flags: { provider: "openai", base_url: "https://server.local/v1" },
      },
    });

    assert.equal(getBaseUrlConfirmationState("aimlapi", "").isConfirmed, true);
    const def = getBaseUrlConfirmationState("aimlapi", "https://api.aimlapi.com/v1/");
    assert.equal(def.isDefaultUrl, true);
    assert.equal(def.isCustomUrl, false);
    assert.equal(def.isConfirmed, true);

    const defOpenAi = getBaseUrlConfirmationState("openai", "https://api.openai.com/v1");
    assert.equal(defOpenAi.isDefaultUrl, true);
    assert.equal(defOpenAi.isConfirmed, true);

    const srv = getBaseUrlConfirmationState("openai", "https://server.local/v1/");
    assert.equal(srv.isServerUrl, true);
    assert.equal(srv.isConfirmed, true);

    const custom = getBaseUrlConfirmationState("openai", "https://custom.local/v1");
    assert.equal(custom.isCustomUrl, true);
    assert.equal(custom.isConfirmed, false);

    store.confirmedBaseUrls.add(custom.cacheKey);
    assert.equal(getBaseUrlConfirmationState("openai", "https://custom.local/v1").isConfirmed, true);
  });

  it("computeFlagsDiffState, getLlmKeyMeta, hasActiveLlmApiKey, and security_hints enforce API-key-only aimlapi/openai defaults", () => {
    assert.deepEqual(VALID_LLM_PROVIDERS, ["aimlapi", "openai"]);
    assert.equal(DEFAULT_STATE.session.flags.provider, "aimlapi");
    assert.equal(DEFAULT_STATE.session.history_limit, 768000);
    assert.equal(DEFAULT_STATE.health.llm.provider, "aimlapi");
    assert.equal(DEFAULT_STATE.health.llm.model, "aimlapi/qwen4-35b-a3b-uncensored");
    assert.equal(DEFAULT_STATE.health.llm.url, "https://api.aimlapi.com/v1");
    assert.equal(normalizeProvider("unknown-provider"), "aimlapi");

    const diff = computeFlagsDiffState(
      { provider: "aimlapi", model: "m1", base_url: "", network: true, security: "auto" },
      { provider: "openai", model: "m1", base_url: "", network: true, security: "auto" }
    );
    assert.equal(diff.isLlmDiff, true);
    assert.equal(diff.isContainerDiff, false);

    const keyMetaMissingOpenAi = getLlmKeyMeta(
      {
        provider: "aimlapi",
        api_keys_set: { aimlapi: true, openai: false },
        key_sources: { aimlapi: "session", openai: "none" },
      },
      "openai"
    );
    assert.equal(keyMetaMissingOpenAi.isSet, false);
    assert.equal(keyMetaMissingOpenAi.keySource, "none");
    assert.equal(keyMetaMissingOpenAi.badgeCls, "badge badge-amber");
    assert.equal(keyMetaMissingOpenAi.pillCls, "mini-pill is-warn");

    const keyMetaMissingAiml = getLlmKeyMeta(
      {
        provider: "aimlapi",
        api_key_set: false,
        key_source: "none",
      },
      "aimlapi"
    );
    assert.equal(keyMetaMissingAiml.isSet, false);
    assert.equal(keyMetaMissingAiml.badgeCls, "badge badge-amber");

    assert.equal(
      hasActiveLlmApiKey({
        session: { flags: { provider: "openai" } },
        health: { llm: { provider: "openai", api_key_set: false } },
      }),
      false
    );
    assert.equal(
      hasActiveLlmApiKey({
        session: { flags: { provider: "openai" } },
        health: { llm: { provider: "openai", api_key_set: true } },
      }),
      true
    );

    const hint = getSecurityHint("auto", { ok: true, image_exists: true, apparmor_loaded: false });
    assert.equal(hint.cls, "is-info");
    const banner = getApparmorBannerState(
      { ok: true, image_exists: true, apparmor_loaded: false, apparmor_restrict_userns: true },
      "apparmor"
    );
    assert.equal(banner.visible, true);
    assert.equal(banner.variant, "warn");
  });

  it("supports Wave 3 advanced LLM flags, reasoning_delta state, and step progress reconciliation", () => {
    assert.equal(MAX_LOGS, 4000);
    assert.equal(DEFAULT_STATE.session.flags.host_network, false);
    assert.equal(DEFAULT_STATE.session.flags.local_llm_uds, false);
    for (const k of ["max_steps", "read_timeout", "max_tokens", "history_limit", "token_limit", "temperature"]) {
      assert.equal(DEFAULT_STATE.session.flags[k], null);
    }

    // 0 temperature differs from null and is preserved on normalizeSession
    const diffTemp = computeFlagsDiffState(
      { ...DEFAULT_STATE.session.flags, temperature: 0 },
      { ...DEFAULT_STATE.session.flags, temperature: null }
    );
    assert.equal(diffTemp.isLlmDiff, true);
    assert.equal(diffTemp.isContainerDiff, false);

    const diffNet = computeFlagsDiffState(
      { ...DEFAULT_STATE.session.flags, local_llm_uds: true },
      { ...DEFAULT_STATE.session.flags, local_llm_uds: false }
    );
    assert.equal(diffNet.isLlmDiff, false);
    assert.equal(diffNet.isContainerDiff, true);

    applyState({
      state_seq: 10,
      session: {
        status: "running",
        phase: "thinking",
        step: 2,
        max_steps: 300,
        flags: { ...DEFAULT_STATE.session.flags, temperature: 0 },
      },
      messages: [],
    });
    assert.equal(store.draftFlags.temperature, 0);
    assert.equal(store.state.session.step, 2);

    // applyReasoningDelta appends reasoning without overwriting streaming phase
    let recoveredCount = 0;
    registerStateCallbacks({ onStreamRecovered: () => (recoveredCount += 1) });
    const r1 = applyReasoningDelta({ id: "r-1", delta: "First ", state_seq: 11 });
    assert.equal(r1.applied, true);
    assert.equal(store.state.session.phase, "thinking");
    assert.equal(store.state.messages[0].reasoning, "First ");
    assert.equal(applyReasoningDelta({ id: "r-1", delta: "stale", state_seq: 10 }).applied, false);
    applyReasoningDelta({ id: "r-1", delta: "thought", state_seq: 12 });
    assert.equal(store.state.messages[0].reasoning, "First thought");
    assert.equal(recoveredCount, 2);

    // session_status with phase === "thinking" preserves streaming reasoning message
    applyIncrementalEvent("session_status", {
      state_seq: 13,
      session: { status: "running", phase: "thinking", step: 3, max_steps: 300 },
    });
    assert.equal(store.state.messages[0].streaming, true);
    assert.equal(store.state.session.step, 3);

    // Stale snapshot poll preserves longer active reasoning delta even when content is empty
    applyState({
      state_seq: 14,
      session: { status: "running", phase: "thinking", step: 3, max_steps: 300 },
      messages: [{ id: "r-1", role: "assistant", content: "", reasoning: "First", streaming: true }],
    });
    assert.equal(store.state.messages[0].reasoning, "First thought");
  });
});

describe("transport.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetTransportStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("createSseFrameParser handles chunk splits, CRLF, comments, and multi-line data", () => {
    const events = [];
    const comments = [];
    const parser = createSseFrameParser({
      onEvent: (event, data) => events.push({ event, data }),
      onComment: (c) => comments.push(c),
    });

    parser.push(": heartbeat\r");
    parser.push("\nevent: health\r\ndata: {\"ok\":");
    parser.push("true}\r\n\r\n");
    parser.push("event: assistant_delta\ndata: line1\ndata: line2\n\n");
    parser.push("", { flush: true });

    assert.deepEqual(comments, [" heartbeat"]);
    assert.deepEqual(events, [
      { event: "health", data: "{\"ok\":true}" },
      { event: "assistant_delta", data: "line1\nline2" },
    ]);
  });

  it("initAuthToken strips ?token and ?code via replaceState and persists only in cookieless mode", () => {
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=tok-123&code=boot-1&keep=1", cookieEnabled: false });
    installWorkbenchElements(domEnv);

    initAuthToken();
    assert.equal(getAuthToken(), "tok-123");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), "tok-123");
    assert.equal(domEnv.historyCalls[0].url, "/?keep=1");

    const hdrs = buildApiHeaders({ "Content-Type": "application/json" }, { includeAuth: true });
    assert.equal(hdrs["X-Qwen-Token"], "tok-123");

    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=tok-cookie", cookieEnabled: true });
    domEnv.sessionStore.setItem(TOKEN_STORAGE_KEY, "stale");
    installWorkbenchElements(domEnv);

    initAuthToken();
    assert.equal(getAuthToken(), "tok-cookie");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
  });

  it("readJsonResponse, buildApiError, apiGet, and apiPost handle CSRF and 403 recovery", async () => {
    const requests = [];
    globalThis.fetch = async (url, init = {}) => {
      requests.push({ url, init });
      if (url === "/api/state") {
        return new Response(
          JSON.stringify({ state_seq: 1, csrf_token: "csrf-xyz", session: {}, health: {} }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/scope") {
        return new Response("<html>502 Bad Gateway</html>", { status: 502 });
      }
      return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
    };

    const st = await apiGet("/api/state");
    assert.equal(st.csrf_token, "csrf-xyz");
    assert.equal(getCsrfToken(), "csrf-xyz");

    await assert.rejects(() => apiPost("/api/scope", { content: "x" }), (err) => {
      assert.equal(err.status, 502);
      assert.equal(err.message, "HTTP 502");
      return true;
    });

    await assert.rejects(() => apiPost("/api/chat/new", {}), (err) => {
      assert.equal(err.status, 403);
      return true;
    });
    assert.equal(store.authFailed, true);
    assert.equal(requests[1].init.headers["X-Qwen-CSRF"], "csrf-xyz");

    submitReauthToken("new-tok");
    assert.equal(store.authFailed, false);
    assert.equal(getAuthToken(), "new-tok");

    const parsedEmpty = await readJsonResponse(new Response(null, { status: 204 }));
    assert.deepEqual(parsedEmpty, { data: null, text: "" });
    const builtErr = buildApiError({ status: 500 }, null, "plain failure");
    assert.equal(builtErr.message, "plain failure");
  });

  it("apiGet triggers auth failure on 403 unless skipAuthHeader, apiPost bails on authInvalidated, and live SSE disconnect shows connecting", async () => {
    const fetchCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      fetchCalls.push({ url, method: init.method || "GET" });
      return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
    };

    await assert.rejects(() => apiGet("/api/state", { skipAuthHeader: true }), { status: 403 });
    assert.equal(store.authFailed, false);

    await assert.rejects(() => apiGet("/api/llm/models"), { status: 403 });
    assert.equal(store.authFailed, true);

    resetTransportStateForTest();
    resetStateStoreForTest();
    fetchCalls.length = 0;
    await assert.rejects(() => apiPost("/api/chat/new", {}), { status: 403 });
    assert.equal(store.authFailed, true);
    assert.deepEqual(
      fetchCalls.map((c) => `${c.method} ${c.url}`),
      ["GET /api/state"]
    );

    resetTransportStateForTest();
    resetStateStoreForTest();
    let createdSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class CapturingEventSource extends OrigEventSource {
      constructor(url) {
        super(url);
        createdSource = this;
      }
    };
    connectSSE({ silent: true });
    assert.ok(createdSource);
    assert.equal(els.sseIndicator.classList.contains("sse-connecting"), false);
    for (const fn of createdSource.listeners.get("open") || []) fn();
    assert.equal(els.sseIndicator.classList.contains("sse-connected"), true);
    await createdSource.onerror();
    assert.equal(els.sseIndicator.classList.contains("sse-connecting"), true);
  });

  it("connectSSE broadcasts assessment_started and assessment_finished events over BroadcastChannel", () => {
    let createdSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class CapturingEventSource extends OrigEventSource {
      constructor(url) {
        super(url);
        createdSource = this;
      }
    };
    const peerChannel = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    const received = [];
    peerChannel.addEventListener("message", (ev) => received.push(ev.data));

    connectSSE({ silent: true });
    const startPayload = {
      run_id: "chat-sse-1",
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/items",
      status: "running",
      timestamp: "2026-12-06T12:00:00.000Z",
    };
    for (const fn of createdSource.listeners.get("assessment_started") || []) {
      fn({ data: JSON.stringify(startPayload) });
    }
    assert.equal(store.activeAssessment?.run_id, "chat-sse-1");
    assert.equal(received.length, 1);
    assert.equal(received[0].type, "sse-assessment-event");
    assert.equal(received[0].eventName, "assessment_started");
    assert.equal(received[0].payload.run_id, "chat-sse-1");
    peerChannel.close();
  });

  it("verifyCookieRejection switches cookielessMode on 401/403 and fetchState deduplicates concurrent requests", async () => {
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: true });
    installWorkbenchElements(domEnv);
    resetTransportStateForTest();
    initAuthToken();
    assert.equal(isCookielessMode(), false);

    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ error: "Auth required" }), { status: 401 });
      }
      return new Response("{}", { status: 200 });
    };
    const rejected = await verifyCookieRejection();
    assert.deepEqual(rejected, { rejected: true, reachable: true });
    setCookielessMode(true);
    assert.equal(isCookielessMode(), true);

    resetTransportStateForTest();
    setCookielessMode(false);
    let stateFetchCount = 0;
    let releaseFirst;
    const firstGate = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        stateFetchCount += 1;
        if (stateFetchCount === 1) await firstGate;
        return new Response(
          JSON.stringify({ state_seq: stateFetchCount, csrf_token: `csrf-${stateFetchCount}` }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 200 });
    };

    const p1 = fetchState({ quiet: true });
    const p2 = fetchState({ quiet: true });
    assert.equal(stateFetchCount, 1);
    releaseFirst();
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1, true);
    assert.equal(r2, true);
    assert.equal(getCsrfToken(), "csrf-1");

    const r3 = await fetchState({ quiet: true });
    assert.equal(stateFetchCount, 2);
    assert.equal(r3, true);
    assert.equal(getCsrfToken(), "csrf-2");
  });

  it("preserves cookieless sessionStorage token across same-tab navigation and recovers SSE tab auth on cookie rejection (P0)", async () => {
    // 1. Navigating between / and /assessment with blocked cookies (cookieEnabled=true) must keep saved sessionStorage token
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: true });
    domEnv.sessionStore.setItem(TOKEN_STORAGE_KEY, "tab-blocked-tok");
    installWorkbenchElements(domEnv);

    initAuthToken();
    assert.equal(getAuthToken(), "tab-blocked-tok");
    assert.equal(isCookielessMode(), true);
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), "tab-blocked-tok");

    // 2. recoverCookieRejectionAuth persists existing token when /api/state rejects cookies
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=persist-after-401", cookieEnabled: true });
    installWorkbenchElements(domEnv);
    initAuthToken();
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ error: "Auth required" }), { status: 401 });
      return new Response("{}", { status: 200 });
    };
    const persisted = await recoverCookieRejectionAuth({ timeoutMs: 20 });
    assert.equal(persisted.rejected, true);
    assert.equal(persisted.token, "persist-after-401");
    assert.equal(isCookielessMode(), true);
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), "persist-after-401");

    // 3. connectSSE source.onerror recovers sibling tab token in-memory when cookieEnabled=true but cookies are blocked
    resetTransportStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: true });
    installWorkbenchElements(domEnv);
    initAuthToken();
    assert.equal(getAuthToken(), "");

    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.addEventListener("message", (ev) => {
      if (ev.data?.type === "auth-token-request") {
        peer.postMessage({
          type: "auth-token-response",
          requestId: ev.data.requestId,
          token: "sibling-tab-tok",
        });
      }
    });

    const sseHeadersSeen = [];
    let capturedSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class extends OrigEventSource {
      constructor(url) {
        super(url);
        capturedSource = this;
      }
    };
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
      }
      if (url === "/api/events") {
        sseHeadersSeen.push(init.headers);
        return new Response("", { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };

    try {
      connectSSE({ silent: true });
      assert.ok(capturedSource);
      await capturedSource.onerror();
      assert.equal(getAuthToken(), "sibling-tab-tok");
      assert.equal(isCookielessMode(), true);
      assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
      assert.equal(sseHeadersSeen[0]?.["X-Qwen-Token"], "sibling-tab-tok");
    } finally {
      peer.close();
    }
  });

  it("handles since_seq unchanged polling, apiPost 403 CSRF refresh retry, forceHeaderAuth SSE retry, resync dedup, and reasoning_delta SSE", async () => {
    // 1. apiPost 403 CSRF refresh retry succeeds when /api/state returns a rotated csrf_token
    let csrfStep = 0;
    const postCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        csrfStep += 1;
        return new Response(
          JSON.stringify({
            state_seq: csrfStep,
            csrf_token: csrfStep === 1 ? "csrf-old" : "csrf-fresh",
            session: { status: "stopped", phase: "idle" },
            health: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/chat/new") {
        postCalls.push(init.headers["X-Qwen-CSRF"]);
        if (init.headers["X-Qwen-CSRF"] === "csrf-old") {
          return new Response(JSON.stringify({ error: "Invalid CSRF" }), { status: 403 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };

    await apiGet("/api/state");
    assert.equal(getCsrfToken(), "csrf-old");
    const postOk = await apiPost("/api/chat/new", {});
    assert.equal(postOk.ok, true);
    assert.deepEqual(postCalls, ["csrf-old", "csrf-fresh"]);
    assert.equal(store.authFailed, false);

    // 2. startPolling sends ?since_seq=<N> and preserves store.state on { unchanged: true }
    resetTransportStateForTest();
    resetStateStoreForTest();
    applyState({
      state_seq: 42,
      session: { status: "running", phase: "idle" },
      messages: [{ id: "m-keep", role: "user", content: "preserve me" }],
    });
    const polledUrls = [];
    globalThis.fetch = async (url) => {
      polledUrls.push(url);
      return new Response(
        JSON.stringify({ unchanged: true, state_seq: 42, csrf_token: "csrf-poll" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const pendingTimers = [];
    let nextFakeId = 50000;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 100) {
        const id = ++nextFakeId;
        pendingTimers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id >= 50000) return;
      origClearTimeout(id);
    };

    try {
      startPolling({ immediate: true });
      await waitForCondition(() => polledUrls.length >= 1 && store.state.messages.length === 1);
      assert.equal(polledUrls[0], "/api/state?since_seq=42");
      assert.equal(store.state.messages.length, 1);
      assert.equal(store.state.messages[0].id, "m-keep");

      // 3. SSE resync followed immediately by state does NOT trigger redundant fetchState
      resetTransportStateForTest();
      let stateGetsDuringResync = 0;
      globalThis.fetch = async (url) => {
        if (String(url).startsWith("/api/state")) stateGetsDuringResync += 1;
        return new Response(JSON.stringify({ state_seq: 50, session: {}, health: {} }), { status: 200 });
      };
      let capturedSource = null;
      const OrigES = globalThis.EventSource;
      globalThis.EventSource = class extends OrigES {
        constructor(url) {
          super(url);
          capturedSource = this;
        }
      };
      const reasoningEvents = [];
      registerTransportCallbacks({
        onReasoningDelta: (d) => reasoningEvents.push(d),
      });
      connectSSE({ silent: true });
      for (const fn of capturedSource.listeners.get("reasoning_delta") || []) {
        fn({ data: JSON.stringify({ id: "r-sse", delta: "abc", state_seq: 43 }) });
      }
      for (const fn of capturedSource.listeners.get("reasoning_delta") || []) {
        fn({ data: JSON.stringify({ id: "r-sse", delta: "dup", state_seq: 42 }) });
      }
      assert.equal(reasoningEvents.length, 1);
      assert.equal(reasoningEvents[0].delta, "abc");

      for (const fn of capturedSource.listeners.get("resync") || []) {
        fn({ data: "{}" });
      }
      for (const fn of capturedSource.listeners.get("state") || []) {
        fn({ data: JSON.stringify({ state_seq: 44, session: { status: "running", phase: "idle" }, health: {} }) });
      }
      assert.equal(stateGetsDuringResync, 0);

      // 4. scheduleSseRetry / enterFallbackMode preserves forceHeaderAuth in cookieless header stream mode
      resetTransportStateForTest();
      setMemoryAuthToken("tok-header-retry");
      const sseRequestHeaders = [];
      let streamDisconnectCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        if (url === "/api/events") {
          sseRequestHeaders.push(init.headers);
          streamDisconnectCount += 1;
          return new Response("down", { status: 503 });
        }
        return new Response(JSON.stringify({ state_seq: 45, session: {}, health: {} }), { status: 200 });
      };
      pendingTimers.length = 0;
      connectSSE({ silent: true, forceHeaderAuth: true });
      const retryTimer = await waitForCondition(() => pendingTimers.find((t) => t.delay >= 10000));
      assert.ok(retryTimer, "Expected SSE retry timer in fallback mode");
      retryTimer.fn();
      await waitForCondition(() => streamDisconnectCount === 2);
      assert.equal(streamDisconnectCount, 2);
      assert.equal(sseRequestHeaders[1]["X-Qwen-Token"], "tok-header-retry");
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });
});

describe("messages.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    domEnv.restore();
    refreshEls();
  });

  it("handleAssistantDelta and flushStreamingUpdates stream incrementally and deduplicate state_seq", () => {
    store.state.session.status = "running";
    store.state.session.phase = "thinking";

    handleAssistantDelta({ id: "m-1", delta: "Hello", state_seq: 10 });
    handleAssistantDelta({ id: "m-1", delta: "stale", state_seq: 9 });
    handleAssistantDelta({ id: "m-1", delta: " world", state_seq: 11 });

    assert.equal(store.state.session.phase, "streaming");
    assert.equal(els.messagesList.getAttribute("aria-busy"), "true");
    assert.equal(els.emptyState.hidden, true);
    assert.equal(els.messagesList.hidden, false);

    flushStreamingUpdates();
    assert.equal(els.messagesList.children.length, 1);
    const bodyText = els.messagesList.children[0].querySelector(".md-body").textContent;
    assert.equal(bodyText, "Hello world");

    handleAssistantDelta({ id: "m-1", delta: "!\n\n```js\nconst x = 1;", state_seq: 12 });
    flushStreamingUpdates();
    handleAssistantDelta({ id: "m-1", delta: "\n```", state_seq: 13 });
    flushStreamingUpdates();
    assert.ok(els.messagesList.children[0].querySelector(".md-code-block"));
  });

  it("renderMessages renders user, tool, error, and assistant cards and preserves toolOpenState", () => {
    store.state.messages = [
      { id: "u1", role: "user", content: "Check host", ts: "12:00:00" },
      {
        id: "t1",
        role: "tool",
        name: "bash",
        arguments: { command: "id" },
        content: "exit=0\nuid=10001",
        approved: true,
        auto_approved: false,
      },
      { id: "e1", role: "error", content: "Upstream timeout" },
      {
        id: "a1",
        role: "assistant",
        content: "Done",
        streaming: false,
        usage: { total_tokens: 42 },
      },
    ];
    renderMessages();
    assert.equal(els.messagesList.children.length, 4);
    assert.equal(els.messagesList.children[0].querySelector(".msg-user-text").textContent, "Check host");
    assert.ok(els.messagesList.children[1].querySelector("details").open);
    assert.equal(els.messagesList.children[2].querySelector(".error-card-body").textContent, "Upstream timeout");
    assert.ok(els.messagesList.children[3].textContent.includes("42 tok"));

    // Toggle tool details closed and verify state survives re-render
    const detailsEl = els.messagesList.children[1].querySelector("details");
    detailsEl.open = false;
    detailsEl.dispatchEvent({ type: "toggle" });
    store.state.messages[3] = { ...store.state.messages[3], content: "Done!" };
    renderMessages();
    assert.equal(els.messagesList.children[1].querySelector("details").open, false);

    store.state.messages = [];
    store.state.session.status = "stopped";
    store.state.health.docker = { image: "custom/qwen:9", image_exists: false };
    renderMessages();
    assert.equal(els.messagesList.children.length, 0);
    assert.equal(store.renderedMessageCache.size, 0);
    assert.equal(store.toolOpenState.size, 0);
    assert.match(els.emptyStatusHint.textContent, /Docker-образ custom\/qwen:9 ещё не собран/);

    store.state.health.docker = { image: "", image_exists: false };
    renderMessages();
    assert.equal(els.emptyStatusHint.textContent.includes("qwen-caido:1"), false);
  });

  it("renderMessages formats assessment_run tool outputs with summary, per-check table, and findings list", () => {
    store.state.messages = [
      {
        id: "t-assess-1",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "api",
          url: "https://staging.example.org/api/items",
          checks: ["json_exposure", "jwt_none"],
        },
        content: JSON.stringify({
          requests: 3,
          results: [
            { scenario: "json_exposure", status: "finding", detail: "GET HTTP 200; JSON: да; подозрительных имён: 1" },
            { scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401; отклонено" },
          ],
          findings: [
            {
              rule: "api.sensitive-fields",
              severity: "info",
              title: "Ответ JSON содержит потенциально чувствительные поля",
              evidence: "GET /api/items: HTTP 200; имена полей: api_key",
              recommendation: "Возвращайте только нужные клиенту поля.",
            },
          ],
        }),
        approved: true,
        auto_approved: false,
      },
      {
        id: "t-assess-err",
        role: "tool",
        name: "assessment_run",
        arguments: { mode: "http", url: "https://evil.invalid/" },
        content: JSON.stringify({ error: "URL отсутствует в SCOPE.md" }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    assert.equal(els.messagesList.children.length, 2);

    const okCard = els.messagesList.children[0];
    assert.equal(okCard.querySelector(".cat-badge").textContent, "Аудит");
    const outerDetails = okCard.querySelector("details");
    assert.equal(outerDetails.open, true);
    assert.match(okCard.querySelector("summary").textContent, /запросов 3, проверок 2, находок 1/);
    const rows = okCard.querySelector("tbody").querySelectorAll("tr");
    assert.equal(rows.length, 2);
    assert.match(rows[0].textContent, /Чувствительные поля JSON/);
    assert.match(rows[0].textContent, /находка/);
    assert.match(rows[1].textContent, /JWT alg=none/);
    assert.match(rows[1].textContent, /неопределённо/);
    assert.match(okCard.textContent, /Находки \(1\)/);
    assert.match(okCard.textContent, /api\.sensitive-fields/);
    assert.match(okCard.textContent, /Возвращайте только нужные клиенту поля/);
    const nestedRawDetails = okCard.querySelectorAll("details")[1];
    assert.ok(nestedRawDetails);
    assert.equal(nestedRawDetails.open, false);

    const errCard = els.messagesList.children[1];
    assert.match(errCard.textContent, /URL отсутствует в SCOPE\.md/);
  });

  it("renderMessages renders P1 comparison, spec_summary, and request_method on assessment_run cards", () => {
    store.state.messages = [
      {
        id: "t-assess-p1",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "access",
          request_method: "PUT",
          url: "https://staging.example.org/api/orders/1",
          other_url: "https://staging.example.org/api/orders/2",
          include_unauth: true,
        },
        content: JSON.stringify({
          requests: 3,
          method: "PUT",
          results: [{ scenario: "access", status: "finding", detail: "Одинаковый HTTP 200" }],
          findings: [],
          comparison: [
            { role: "owner", status: 200, bytes: 120 },
            { role: "other", status: 200, bytes: 120 },
            { role: "unauth", status: 401, bytes: 18 },
          ],
          spec_summary: { title: "Shop API", api_version: "2.0", endpoint_count: 6 },
        }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    assert.match(card.querySelector(".tool-arg-preview").textContent, /PUT https:\/\/staging\.example\.org\/api\/orders\/1/);
    assert.match(card.textContent, /Метод: PUT/);
    assert.match(card.textContent, /Другой URL: https:\/\/staging\.example\.org\/api\/orders\/2/);
    assert.match(card.textContent, /Без авторизации: да/);
    assert.match(card.textContent, /owner: HTTP 200 \(120 Б\)/);
    assert.match(card.textContent, /Shop API v2\.0 · endpoints: 6/);
  });

  it("renderMessages renders P2 diagnostics baseline_vs_probe details, comparison table, and OWASP/CWE badges", () => {
    store.state.messages = [
      {
        id: "t-assess-p2",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "api",
          request_method: "POST",
          url: "https://staging.example.org/api/users",
          checks: ["mass_assignment"],
        },
        content: JSON.stringify({
          requests: 3,
          method: "POST",
          comparison: [
            { role: "owner", method: "GET", url: "https://staging.example.org/api/orders/1", status: 200, bytes: 95, sha256: "deadbeef12345678" },
            { role: "other", method: "GET", url: "https://staging.example.org/api/orders/1", status: 403, bytes: 24, sha256: "cafebabe87654321" },
          ],
          results: [
            {
              scenario: "mass_assignment",
              status: "finding",
              detail: "POST HTTP 200; приняты лишние поля",
              diagnostics: {
                method: "POST",
                path: "/api/users",
                status: 200,
                content_type: "application/json",
                bytes: 184,
                duration_ms: 19,
                owasp_api: "API3:2023",
                cwe: "CWE-915",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 140,
                  probe_status: 200,
                  probe_bytes: 184,
                  added_keys: ["role", "is_admin"],
                  removed_keys: [],
                  changed_keys: ["updated_at"],
                  added_count: 3,
                },
              },
            },
          ],
          findings: [
            {
              rule: "api.mass-assignment",
              severity: "medium",
              title: "Возможное массовое назначение (BOPLA)",
              evidence: "POST /api/users: добавлено поле role",
              recommendation: "Используйте явный allowlist полей.",
              owasp_api: "API3:2023",
              cwe: "CWE-915",
            },
          ],
        }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    // Results table still has 1 row (diagnostics uses list, not nested tr)
    const resultRows = card.querySelectorAll("tbody")[1].querySelectorAll("tr");
    assert.equal(resultRows.length, 1);
    assert.match(card.textContent, /API3:2023/);
    assert.match(card.textContent, /CWE-915/);
    assert.match(card.textContent, /POST \/api\/users/);
    assert.match(card.textContent, /184 Б/);
    assert.match(card.textContent, /19 мс/);
    assert.match(card.textContent, /role, is_admin \(всего 3\)/);
    assert.match(card.textContent, /deadbeef1234/);
    assert.match(card.textContent, /owner: HTTP 200 \(95 Б\)/);
  });

  it("renderMessages redacts secret query parameters in assessment_run url and other_url", () => {
    store.state.messages = [
      {
        id: "t-assess-secret-urls",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "access",
          request_method: "GET",
          url: "https://staging.example.org/api/orders/1?api_key=leak-primary&view=full",
          other_url: "https://staging.example.org/api/orders/2?token=leak-other&tab=items",
          openapi_url: "https://staging.example.org/openapi.json?secret=leak-spec&v=1",
        },
        content: JSON.stringify({
          requests: 2,
          mode: "access",
          results: [{ scenario: "access", status: "clear", detail: "HTTP 403" }],
          findings: [],
        }),
        approved: true,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    assert.equal(card.textContent.includes("leak-primary"), false);
    assert.equal(card.textContent.includes("leak-other"), false);
    assert.equal(card.textContent.includes("leak-spec"), false);
    assert.match(card.querySelector(".tool-arg-preview").textContent, /api_key=%5BREDACTED%5D/);
    assert.match(card.textContent, /secret=%5BREDACTED%5D/);
    assert.match(card.textContent, /Другой URL: https:\/\/staging\.example\.org\/api\/orders\/2\?token=%5BREDACTED%5D&tab=items/);

    const consoleLink = card.querySelectorAll("a").find((a) => a.href.startsWith("/assessment"));
    assert.ok(consoleLink);
    assert.doesNotMatch(consoleLink.href, /leak-primary/);
    assert.match(consoleLink.href, /method=GET/);
    assert.match(consoleLink.href, /mode=access/);
    assert.equal(consoleLink.target, "_blank");
    assert.equal(consoleLink.rel, "noopener noreferrer");
    assert.match(consoleLink.textContent, /Открыть в консоли аудита/);
  });

  it("renderMessages uses [REDACTED_URL] fallback for malformed or unsafe assessment_run URLs", () => {
    store.state.messages = [
      {
        id: "t-assess-malformed-urls",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "access",
          request_method: "GET",
          url: "https://bad host/private?token=secret-raw",
          other_url: "javascript:alert(1)",
        },
        content: JSON.stringify({
          requests: 1,
          mode: "access",
          results: [{ scenario: "access", status: "clear", detail: "HTTP 403" }],
          findings: [],
        }),
        approved: true,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    assert.equal(card.textContent.includes("secret-raw"), false);
    assert.equal(card.textContent.includes("bad host"), false);
    assert.equal(card.textContent.includes("javascript:alert"), false);
    assert.match(card.querySelector(".tool-arg-preview").textContent, /\[REDACTED_URL\]/);
    assert.match(card.querySelector(".tool-args-block").textContent, /\[REDACTED_URL\]/);
  });

  it("renders live and finalized thinking blocks safely, folds <think> tags, and supports interrupted/Continue/Retry cards", () => {
    const callbacksFired = { continueCount: 0, retryTexts: [] };
    registerMessageCallbacks({
      onContinueTurn: () => {
        callbacksFired.continueCount += 1;
      },
      onRetryPrompt: (text) => {
        callbacksFired.retryTexts.push(text);
      },
    });

    // 1. Live reasoning_delta renders open <details class="thinking-block">, then auto-collapses when answer streams
    store.state.session.status = "running";
    store.state.session.phase = "idle";
    handleReasoningDelta({ id: "m-think", delta: "Analyzing <script>alert(1)</script>", state_seq: 1 });
    flushStreamingUpdates();

    assert.equal(els.messagesList.children.length, 1);
    const liveCard = els.messagesList.children[0];
    const thinkDetails = liveCard.querySelector("details.thinking-block");
    assert.ok(thinkDetails);
    assert.equal(thinkDetails.hidden, false);
    assert.equal(thinkDetails.open, true);
    assert.equal(thinkDetails.classList.contains("is-live"), true);
    assert.equal(liveCard.querySelectorAll("script").length, 0);
    assert.ok(thinkDetails.textContent.includes("<script>alert(1)</script>"));

    handleAssistantDelta({ id: "m-think", delta: "Safe answer", state_seq: 2 });
    flushStreamingUpdates();
    assert.equal(thinkDetails.open, false);
    assert.equal(thinkDetails.classList.contains("is-live"), false);
    assert.equal(liveCard.querySelector(".md-body").textContent, "Safe answer");

    // 2. Manual user toggle on thinking-block survives subsequent updates
    thinkDetails.open = true;
    thinkDetails.dispatchEvent({ type: "toggle" });
    handleAssistantDelta({ id: "m-think", delta: "!", state_seq: 3 });
    flushStreamingUpdates();
    assert.equal(thinkDetails.open, true);

    // 3. <think> inside content, interrupted partial card, Continue on step_limit/length, and Retry on error
    store.state.messages = [
      { id: "u-retry", role: "user", content: "Check /api/users" },
      {
        id: "a-int",
        role: "assistant",
        content: "<think>thought <img src=x onerror=alert(9)></think>\nPartial reply",
        interrupted: true,
        streaming: false,
      },
      { id: "e-retry", role: "error", content: "ReadTimeout" },
      {
        id: "a-limit",
        role: "assistant",
        content: "Stopped at limit",
        finish_reason: "length",
        truncated: true,
        step_limit: true,
        streaming: false,
      },
    ];
    store.state.session.status = "running";
    store.state.session.phase = "idle";
    store.state.session.step_limit_reached = true;
    renderMessages();

    const intRow = els.messagesList.children[1];
    assert.ok(intRow.querySelector(".msg-interrupted-badge"));
    assert.ok(intRow.querySelector("details.thinking-block"));
    assert.equal(intRow.querySelectorAll("img").length, 0);
    assert.equal(intRow.querySelector(".md-body").textContent, "Partial reply");

    const errRow = els.messagesList.children[2];
    const retryBtn = errRow.querySelector(".msg-retry-btn");
    assert.ok(retryBtn);
    assert.equal(retryBtn.disabled, false);
    retryBtn.click();
    assert.deepEqual(callbacksFired.retryTexts, ["Check /api/users"]);

    const limitRow = els.messagesList.children[3];
    const continueBtn = limitRow.querySelector(".msg-continue-btn");
    assert.ok(continueBtn);
    assert.equal(continueBtn.disabled, false);
    continueBtn.click();
    assert.equal(callbacksFired.continueCount, 1);

    // Buttons disable cleanly when session is busy
    store.state.session.phase = "thinking";
    renderMessages();
    assert.equal(els.messagesList.children[2].querySelector(".msg-retry-btn").disabled, true);
    assert.equal(els.messagesList.children[3].querySelector(".msg-continue-btn").disabled, true);
  });

  it("windows long chats (>120 messages), renders day dividers & date-aware timestamps, and detects long middle edits", () => {
    // 1. <= 120 messages render all immediately without window banner, with day dividers across days
    const day1 = new Date(2026, 10, 10, 14, 0, 0).toISOString();
    const day2 = new Date(2026, 10, 11, 9, 30, 0).toISOString();
    store.state.messages = [
      { id: "d1", role: "user", content: "Day one question", ts: day1 },
      { id: "d2", role: "assistant", content: "Day two reply", ts: day2, streaming: false },
    ];
    renderMessages();
    assert.equal(els.messagesList.querySelector(".msg-history-banner"), null);
    const dividers = els.messagesList.querySelectorAll(".msg-day-divider");
    assert.equal(dividers.length, 1);
    assert.match(els.messagesList.children[0].textContent, /\d{2}\.\d{2}\.\d{4}/);

    // 2. Editing the middle of a >4 KiB message still updates DOM
    const prefix = "A".repeat(2000);
    const suffix = "Z".repeat(2000);
    store.state.messages = [
      { id: "long-1", role: "assistant", content: `${prefix}OLD_MID${suffix}`, streaming: false },
    ];
    renderMessages();
    assert.ok(els.messagesList.children[0].textContent.includes("OLD_MID"));
    store.state.messages = [
      { id: "long-1", role: "assistant", content: `${prefix}NEW_MID${suffix}`, streaming: false },
    ];
    renderMessages();
    assert.ok(els.messagesList.children[0].textContent.includes("NEW_MID"));

    // 3. >120 messages window to latest 100 with "Показать ещё 100" / "Показать все" and reset on session switch
    store.state.session.active_session_id = "sess-long-1";
    store.state.messages = Array.from({ length: 135 }, (_, i) => ({
      id: `m-${i}`,
      role: i % 2 === 0 ? "user" : "assistant",
      content: `Turn ${i}`,
      streaming: false,
    }));
    renderMessages();
    const banner = els.messagesList.querySelector(".msg-history-banner");
    assert.ok(banner);
    assert.match(banner.textContent, /Показаны последние 100 из 135 сообщений/);
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 100);
    assert.equal(els.messagesList.querySelector(".msg-row").dataset.msgId, "m-35");

    banner.querySelector(".msg-window-more-btn").click();
    assert.equal(els.messagesList.querySelector(".msg-history-banner"), null);
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 135);

    // Reset back to 240 messages and verify "Показать ещё 100" increments by 100, then "Показать все" shows all
    store.messagesVisibleLimit = 100;
    store.state.messages = Array.from({ length: 240 }, (_, i) => ({
      id: `n-${i}`,
      role: "user",
      content: `Msg ${i}`,
    }));
    renderMessages();
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 100);
    els.messagesList.querySelector(".msg-window-more-btn").click();
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 200);
    assert.match(els.messagesList.querySelector(".msg-history-banner").textContent, /Показаны последние 200 из 240/);
    els.messagesList.querySelector(".msg-window-all-btn").click();
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 240);
    assert.equal(els.messagesList.querySelector(".msg-history-banner"), null);

    // Switching session via applyState resets messagesVisibleLimit back to 100
    registerStateCallbacks({ onRenderAll: renderMessages, onRenderMessages: renderMessages });
    applyState({
      state_seq: 99,
      session: { status: "stopped", active_session_id: "sess-long-2" },
      messages: Array.from({ length: 150 }, (_, i) => ({
        id: `p-${i}`,
        role: "user",
        content: `Other ${i}`,
      })),
    });
    assert.equal(store.messagesVisibleLimit, 100);
    assert.equal(els.messagesList.querySelectorAll(".msg-row").length, 100);
  });
});

describe("modals.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("openModal/closeModal toggle background inertness and guard dirty SCOPE.md edits", () => {
    store.initialStateLoaded = true;
    store.state.scope.content = "original scope";
    els.editScopeBtn.focus();

    openScopeModal();
    assert.equal(els.scopeModal.hidden, false);
    assert.equal(els.appShell.inert, true);
    assert.equal(domEnv.doc.activeElement, els.scopeEditorTextarea);

    els.scopeEditorTextarea.value = "edited scope";
    assert.equal(isScopeModalDirty(), true);

    domEnv.win.confirm = () => false;
    assert.equal(closeModal(els.scopeModal), false);
    assert.equal(els.scopeModal.hidden, false);

    syncScopeOriginalContent("edited scope");
    assert.equal(isScopeModalDirty(), false);
    assert.equal(closeModal(els.scopeModal), true);
    assert.equal(els.scopeModal.hidden, true);
    assert.equal(els.appShell.inert, false);
    assert.equal(domEnv.doc.activeElement, els.editScopeBtn);
  });

  it("renderLogsModal renders ARIA filter tabs and updates dynamic build status", () => {
    store.state.logs = [
      { seq: 1, ts: "12:00:00", source: "server", text: "booted" },
      { seq: 2, ts: "12:00:01", source: "docker", text: "container ready" },
    ];
    store.logSources = new Set(["all", "server", "docker"]);
    openModal(els.logsModal);
    const tabs = els.logsFilterBar.querySelectorAll('[role="tab"]');
    assert.equal(tabs.length, 3);
    assert.ok(tabs[0].id);
    assert.equal(tabs[0].getAttribute("aria-selected"), "true");
    assert.equal(tabs[0].getAttribute("aria-controls"), "logs-stream");
    assert.equal(els.logsStream.getAttribute("aria-labelledby"), tabs[0].id);

    tabs[2].click();
    assert.equal(store.activeLogFilter, "docker");
    assert.equal(els.logsStream.getAttribute("aria-labelledby"), tabs[2].id);
    assert.equal(els.logsStream.children.length, 1);

    appendLogToLogsModal({ seq: 3, ts: "12:00:02", source: "docker", text: "exec ok" });
    assert.equal(els.logsStream.children.length, 2);
    store.state.health.docker = { building: true, image: "custom/qwen:2.1" };
    renderLogsModal({ forceFull: true });
    assert.match(els.logsBuildStatus.textContent, /custom\/qwen:2\.1/);
    assert.equal(els.logsBuildStatus.textContent.includes("qwen-caido:1"), false);
    closeModal(els.logsModal);
  });

  it("renderLogsModal handles incremental tail-diffing and MAX_LOGS DOM cap", () => {
    store.logEpoch = 1;
    store.state.logs = [
      { seq: 1, ts: "12:00:00", source: "docker", text: "starting" },
      { seq: 2, ts: "12:00:01", source: "docker", text: "ready" },
    ];
    openModal(els.logsModal);
    assert.equal(els.logsStream.children.length, 2);

    // Incremental snapshot update appends only the new tail entry without full DOM clear
    const firstNode = els.logsStream.children[0];
    store.state.logs = [
      ...store.state.logs,
      { seq: 3, ts: "12:00:02", source: "docker", text: "listening" },
    ];
    renderLogsModal({ forceFull: false });
    assert.equal(els.logsStream.children.length, 3);
    assert.equal(els.logsStream.children[0], firstNode);

    // Live appendLogToLogsModal enforces MAX_LOGS DOM cap cleanly
    for (let i = 4; i <= MAX_LOGS + 5; i += 1) {
      appendLogToLogsModal({ seq: i, ts: "12:00:03", source: "docker", text: `line-${i}` });
    }
    assert.equal(els.logsStream.children.length, MAX_LOGS);
    assert.match(els.logsStream.lastElementChild.textContent, new RegExp(`line-${MAX_LOGS + 5}`));
  });
});

describe("views.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("renders header, health, flags, budget, MCP tools, approval dock, and composer", () => {
    store.initialStateLoaded = true;
    store.state.session = {
      status: "running",
      phase: "waiting_approval",
      flags: {
        provider: "aimlapi",
        model: "aimlapi/qwen4-35b-a3b-uncensored",
        base_url: "",
        network: true,
        login: false,
        security: "auto",
        bypass_permissions: false,
      },
      tools: ["bash"],
      mcp_servers: { Shell: ["bash"] },
      history_bytes: 9500,
      history_limit: 10000,
      last_error: null,
    };
    store.draftFlags = { ...store.state.session.flags };
    store.state.health = {
      llm: {
        ok: true,
        provider: "aimlapi",
        model: "aimlapi/qwen4-35b-a3b-uncensored",
        api_key_set: true,
        key_source: "session",
        api_keys_set: { aimlapi: true },
        key_sources: { aimlapi: "session" },
        detail: "OK",
      },
      docker: { ok: true, image: "qwen-client:1", image_exists: true, apparmor_loaded: true },
    };
    store.state.pending_approval = {
      id: "apr-1",
      name: "bash",
      arguments: JSON.stringify({ command: "ls -la" }),
    };

    renderHeader();
    assert.equal(els.sessionStatusText.textContent, "Активна");
    assert.equal(els.headerPhasePill.hidden, false);

    renderHealth();
    assert.equal(els.healthLlmTitle.textContent, "AI/ML API");
    assert.equal(els.healthLlmBadge.textContent, "Готов");
    assert.equal(els.healthDockerImage.textContent, "qwen-client:1");
    store.state.health.docker.image = "";
    renderHealth();
    assert.equal(els.healthDockerImage.textContent, "—");
    store.state.health.docker.image = "qwen-client:1";

    renderFlags();
    assert.equal(els.llmKeySection.hidden, false);
    assert.equal(els.llmKeyRequiredHint.hidden, true);
    assert.equal(els.llmKeyStatus.textContent, "Ключ: в памяти");

    renderSessionAndBudget();
    assert.equal(els.contextBudgetPct.textContent, "95%");
    assert.equal(els.contextBudgetBar.getAttribute("aria-valuenow"), "95");
    assert.ok(els.contextBudgetFill.classList.contains("level-danger"));

    renderMcpTools();
    assert.equal(els.toolsTotalBadge.textContent, "1");

    renderApprovalDock();
    assert.equal(els.approvalDock.hidden, false);
    assert.equal(els.approvalToolName.textContent, "bash");
    assert.equal(els.approvalNetworkWarn.hidden, false);
    assert.equal(els.approvalHighlights.hidden, false);

    els.composerInput.value = "/new";
    store.state.pending_approval = null;
    store.state.session.phase = "idle";
    renderComposer();
    assert.equal(els.composerSendBtn.disabled, false);
  });

  it("getToolCategory classifies assessment_ tools and renderMcpTools merges session.tools with non-empty mcp_servers", () => {
    assert.deepEqual(getToolCategory("assessment_run"), {
      id: "assessment",
      label: "Аудит",
      cls: "cat-mcp",
    });
    assert.deepEqual(getToolCategory("assessment_catalog"), {
      id: "assessment",
      label: "Аудит",
      cls: "cat-mcp",
    });

    store.state.session.mcp_servers = {
      Shell: ["bash"],
      Playwright: ["browser_navigate"],
    };
    store.state.session.tools = [
      "bash",
      "browser_navigate",
      "assessment_catalog",
      "assessment_run",
      "custom_extra_tool",
    ];
    renderMcpTools();
    assert.equal(els.toolsTotalBadge.textContent, "5");
    const groups = els.mcpToolsContainer.querySelectorAll(".tool-group");
    assert.equal(groups.length, 4);
    const groupTexts = groups.map((g) => g.textContent);
    assert.ok(groupTexts.some((t) => t.includes("Аудит") && t.includes("assessment_catalog") && t.includes("assessment_run")));
    assert.ok(groupTexts.some((t) => t.includes("Прочие") && t.includes("custom_extra_tool")));
    assert.ok(groupTexts.some((t) => t.includes("Shell") && t.includes("bash")));
    assert.ok(groupTexts.some((t) => t.includes("Playwright") && t.includes("browser_navigate")));
  });

  it("renderApprovalDock highlights assessment_run fields and clearly flags state-changing checks", () => {
    store.state.pending_approval = {
      id: "apr-assess-mut",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        url: "https://staging.example.org/api/items",
        checks: ["nosql_operator", "mass_assignment"],
        request_method: "POST",
        parameter: "filter.name",
        field: "filter.name",
        readback_url: "https://staging.example.org/api/items/test-1",
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalDock.hidden, false);
    assert.equal(els.approvalCategoryBadge.textContent, "Аудит");
    assert.equal(els.approvalHighlights.hidden, false);
    const hlText = els.approvalHighlights.textContent;
    assert.match(hlText, /State-Changing/);
    assert.match(hlText, /POST/);
    assert.match(hlText, /nosql_operator/);
    assert.match(hlText, /mass_assignment/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/items/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/items\/test-1/);
    assert.match(hlText, /filter\.name/);
    assert.match(hlText, /api/);

    store.state.pending_approval = {
      id: "apr-assess-access",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "function",
        url: "https://staging.example.org/api/admin",
        scenarios: ["headers"],
      }),
    };
    renderApprovalDock();
    const accessHlText = els.approvalHighlights.textContent;
    assert.equal(accessHlText.includes("State-Changing"), false);
    assert.match(accessHlText, /access/);
    assert.match(accessHlText, /function/);
    assert.match(accessHlText, /headers/);
  });

  it("renderApprovalDock renders P1 public_assessment_args fields and flags PUT/PATCH/DELETE as State-Changing", () => {
    store.state.pending_approval = {
      id: "apr-assess-p1",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        request_method: "PATCH",
        content_type: "application/json",
        url: "https://staging.example.org/api/orders/1?view=full&token=***",
        other_url: "https://staging.example.org/api/orders/2",
        checks: ["mass_assignment", "rate_limit"],
        body_keys: ["status", "role"],
        json_body_keys: ["status", "role"],
        raw_request_summary: "PATCH /api/orders/1",
        setup_summary: "POST /api/login",
        has_authorization: true,
        has_cookie: true,
        has_owner_creds: true,
        has_other_creds: true,
        has_custom_headers: true,
        include_unauth: true,
      }),
    };
    renderApprovalDock();
    const hlText = els.approvalHighlights.textContent;
    assert.match(hlText, /State-Changing/);
    assert.match(hlText, /Изменяющий метод/);
    assert.match(hlText, /PATCH/);
    assert.match(hlText, /application\/json/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/orders\/2/);
    assert.match(hlText, /status, role/);
    assert.match(hlText, /PATCH \/api\/orders\/1/);
    assert.match(hlText, /POST \/api\/login/);
    assert.match(hlText, /Authorization/);
    assert.match(hlText, /Cookie/);
    assert.match(hlText, /Custom Headers/);
    assert.match(hlText, /Owner creds/);
    assert.match(hlText, /Other creds/);
    assert.match(hlText, /Да \(без токена\)/);

    // graphql_schema defaults to POST unless explicit GET
    store.state.pending_approval = {
      id: "apr-gql-post",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);
    assert.match(els.approvalHighlights.textContent, /graphql_schema/);

    store.state.pending_approval = {
      id: "apr-gql-get",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        request_method: "GET",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    store.state.pending_approval = {
      id: "apr-gql-raw-get",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        raw_request_summary: "GET /graphql",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    // Owner/other prefixed mutating raw_request_summary must trigger State-Changing
    store.state.pending_approval = {
      id: "apr-access-owner-post",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: POST /api/orders/1",
        url: "https://staging.example.org/api/orders/1",
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);

    store.state.pending_approval = {
      id: "apr-access-other-delete",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: GET /api/orders/1; other: DELETE /api/orders/2",
        url: "https://staging.example.org/api/orders/1",
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);

    // Benign GET paths containing /post/ must not trigger State-Changing
    store.state.pending_approval = {
      id: "apr-access-get-post-path",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: GET /api/post/1; other: GET /api/post/2",
        url: "https://staging.example.org/api/post/1",
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    // ssrf_probe with json/form body location triggers State-Changing even without explicit POST
    store.state.pending_approval = {
      id: "apr-ssrf-json",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        parameter_location: "json",
        json_body_keys: ["webhook"],
        url: "https://staging.example.org/api/fetch",
        checks: ["ssrf_probe"],
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);
  });

  it("renders mandatory API key status, hints, and composer lock for both aimlapi and openai", () => {
    for (const [provider, title, envVar] of [
      ["aimlapi", "AI/ML API", "AIMLAPI_API_KEY"],
      ["openai", "OpenAI / Compatible API", "OPENAI_API_KEY"],
    ]) {
      store.state.session = {
        status: "running",
        phase: "idle",
        flags: {
          provider,
          model: "",
          base_url: "",
          network: false,
          login: false,
          security: "auto",
          bypass_permissions: false,
        },
        tools: [],
        mcp_servers: {},
        history_bytes: 0,
        history_limit: 768000,
        last_error: null,
      };
      store.draftFlags = { ...store.state.session.flags };
      store.state.health = {
        llm: {
          ok: false,
          provider,
          url: "",
          model: "",
          api_key_set: false,
          key_source: "none",
          api_keys_set: { aimlapi: false, openai: false },
          key_sources: { aimlapi: "none", openai: "none" },
          detail: "",
        },
        docker: { ok: true, image: "qwen:1", image_exists: true, apparmor_loaded: true },
      };

      renderHealth();
      assert.equal(els.healthLlmTitle.textContent, title);
      assert.equal(els.healthLlm.dataset.state, "warn");
      assert.equal(els.healthLlmBadge.textContent, "Ключ не задан");
      assert.equal(els.healthLlmPills.hidden, true);
      assert.ok(els.healthLlmDetail.textContent.includes(envVar));

      renderFlags();
      assert.equal(els.llmBaseUrlGroup.hidden, false);
      assert.equal(els.llmKeySection.hidden, false);
      assert.equal(els.llmKeyRequiredHint.hidden, true);
      assert.equal(els.llmKeyStatus.textContent, "Ключ: не задан");
      assert.ok(els.llmKeyStatus.classList.contains("badge-amber"));

      els.composerInput.value = "Привет";
      renderComposer();
      assert.equal(els.composerKeyWarning.hidden, false);
      assert.ok(els.composerKeyWarningText.textContent.includes(envVar));
      assert.equal(els.composerSendBtn.disabled, true);

      els.composerInput.value = "/new";
      renderComposer();
      assert.equal(els.composerSendBtn.disabled, false);

      store.state.health.llm = {
        ...store.state.health.llm,
        ok: true,
        api_key_set: true,
        key_source: "session",
        api_keys_set: { aimlapi: provider === "aimlapi", openai: provider === "openai" },
        key_sources: { aimlapi: provider === "aimlapi" ? "session" : "none", openai: provider === "openai" ? "session" : "none" },
        detail: "Доступен",
      };
      els.composerInput.value = "Привет";
      renderHealth();
      renderFlags();
      renderComposer();
      assert.equal(els.healthLlmBadge.textContent, "Готов");
      assert.equal(els.llmKeyRequiredHint.hidden, true);
      assert.equal(els.composerKeyWarning.hidden, true);
      assert.equal(els.composerSendBtn.disabled, false);
    }
  });

  it("renderPhaseBanner surfaces active chat assessment mode during running_tool phase", () => {
    store.state.session = { status: "running", phase: "running_tool" };
    store.activeAssessment = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/orders",
    };
    renderPhaseBanner();
    assert.equal(els.phaseBanner.hidden, false);
    assert.match(els.phaseBannerSub.textContent, /проверка \(api\)/i);
  });

  it("renderSessionAndBudget falls back to 768000 bytes when session.history_limit is missing or zero", () => {
    store.state.session = {
      status: "running",
      phase: "idle",
      flags: { ...DEFAULT_STATE.session.flags },
      tools: [],
      mcp_servers: {},
      history_bytes: 384000,
      history_limit: 0,
      last_error: null,
    };

    renderSessionAndBudget();
    assert.equal(els.contextBudgetPct.textContent, "50%");
    assert.equal(els.contextBudgetBar.getAttribute("aria-valuenow"), "50");
    assert.equal(
      els.contextBudgetText.textContent,
      `${formatBytes(384000)} / ${formatBytes(768000)} байт`
    );
    assert.ok(els.contextBudgetFill.classList.contains("level-ok"));
  });

  it("renders Wave 3 advanced flag inputs, step progress (Шаг X / Y), and desktop/mobile empty error banner", () => {
    store.state.session = {
      status: "running",
      phase: "thinking",
      step: 4,
      max_steps: 300,
      step_limit_reached: false,
      flags: {
        ...DEFAULT_STATE.session.flags,
        max_steps: 300,
        read_timeout: 1800,
        max_tokens: 16384,
        history_limit: 500000,
        token_limit: null,
        temperature: 0,
        host_network: true,
        local_llm_uds: true,
      },
      tools: [],
      mcp_servers: {},
      history_bytes: 100000,
      history_limit: 0,
      last_error: "LLM connection dropped",
    };
    store.draftFlags = { ...store.state.session.flags };

    syncFlagsInputs();
    assert.equal(els.flagMaxSteps.value, "300");
    assert.equal(els.flagReadTimeout.value, "1800");
    assert.equal(els.flagMaxTokens.value, "16384");
    assert.equal(els.flagHistoryLimit.value, "500000");
    assert.equal(els.flagTokenLimit.value, "");
    assert.equal(els.flagTemperature.value, "0");
    assert.equal(els.flagHostNetwork.checked, true);
    assert.equal(els.flagLocalLlmUds.checked, true);

    renderPhaseBanner();
    assert.equal(els.phaseBannerStep.hidden, false);
    assert.equal(els.phaseBannerStep.textContent, "Шаг 4 / 300");

    renderSessionAndBudget();
    assert.equal(els.sessionStepProgress.hidden, false);
    assert.equal(els.sessionStepProgress.textContent, "Шаг 4 / 300");
    assert.equal(els.contextBudgetPct.textContent, "20%");
    assert.equal(els.emptyErrorBanner.hidden, false);
    assert.equal(els.emptyErrorText.textContent, "LLM connection dropped");

    store.mobileErrorDismissedKey = "LLM connection dropped";
    renderEmptyErrorBanner();
    assert.equal(els.emptyErrorBanner.hidden, true);
    renderSessionAndBudget();
    assert.equal(els.emptyErrorBanner.hidden, true);
    store.state.session.last_error = "New error";
    renderSessionAndBudget();
    assert.equal(els.emptyErrorText.textContent, "New error");
    assert.equal(els.emptyErrorBanner.hidden, false);
    store.state.session.last_error = "";
    renderSessionAndBudget();
    assert.equal(els.emptyErrorText.textContent, "");
    assert.equal(els.emptyErrorBanner.hidden, true);
  });
});

describe("actions.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("collectFlagsPayload preserves aimlapi/openai base_url and switchDraftProvider preserves per-provider drafts", () => {
    const payload = collectFlagsPayload({
      provider: "aimlapi",
      model: " aimlapi/qwen4-35b-a3b-uncensored ",
      base_url: " https://api.aimlapi.com/v1 ",
      caido: true,
      proxy: true,
      security: "invalid-mode",
    });
    assert.equal(payload.provider, "aimlapi");
    assert.equal(payload.model, "aimlapi/qwen4-35b-a3b-uncensored");
    assert.equal(payload.base_url, "https://api.aimlapi.com/v1");
    assert.equal(payload.security, "auto");
    assert.equal(Object.hasOwn(payload, "caido"), false);
    assert.equal(Object.hasOwn(payload, "proxy"), false);

    store.draftFlags = { provider: "openai", model: "gpt-4o", base_url: "https://custom.local/v1" };
    switchDraftProvider("aimlapi");
    assert.equal(store.draftFlags.provider, "aimlapi");
    assert.equal(store.draftFlags.model, "");
    assert.equal(store.draftFlags.base_url, "");
    switchDraftProvider("openai");
    assert.equal(store.draftFlags.model, "gpt-4o");
    assert.equal(store.draftFlags.base_url, "https://custom.local/v1");
  });

  it("handleGlobalKeydown respects debounce, interactive targets, modals, and Russian Y/N shortcuts", async () => {
    const approvedCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-1" }), { status: 200 });
      }
      approvedCalls.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.pending_approval = { id: "apr-1", name: "bash", arguments: "{}" };
    store.approvalAppearedAt = Date.now();
    // Inside 350ms debounce window -> ignored
    handleGlobalKeydown({
      key: "y",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    assert.equal(approvedCalls.length, 0);

    // After debounce, interactive target (composerInput) -> ignored for Y/N
    store.approvalAppearedAt = Date.now() - 1000;
    handleGlobalKeydown({
      key: "y",
      target: els.composerInput,
      preventDefault() {},
    });
    assert.equal(approvedCalls.length, 0);

    // Non-interactive target with Russian layout 'н' -> approves
    handleGlobalKeydown({
      key: "н",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await flushMicrotasks();
    assert.equal(approvedCalls.length, 1);
    assert.deepEqual(approvedCalls[0].body, { id: "apr-1", allow: true });
  });

  it("leaves Enter to the IME and preserves composer shortcuts after composition", async () => {
    captureCsrfToken({ csrf_token: "unit" });
    store.state.session.status = "running";
    store.state.session.phase = "idle";
    store.state.health.llm.key_sources = { aimlapi: "session" };
    const sent = [];
    globalThis.fetch = async (path, opts) => {
      sent.push([path, JSON.parse(opts.body).text]);
      return Response.json({ ok: true });
    };
    bindEvents();
    const enter = (keys) => els.composerInput.dispatchEvent({ type: "keydown", key: "Enter", ...keys });
    for (const modifier of [{}, { ctrlKey: true }, { metaKey: true }]) {
      els.composerInput.value = "文字";
      assert.equal(enter({ ...modifier, isComposing: true }), true);
      assert.equal(enter({ shiftKey: true }), true);
      await flushMicrotasks();
      assert.equal(els.composerInput.value, "文字");
      assert.equal(sent.length, 0);
      assert.equal(enter(modifier), false);
      await flushMicrotasks();
      assert.deepEqual(sent.splice(0), [["/api/chat/prompt", "文字"]]);
      assert.equal(els.composerInput.value, "");
    }
  });

  it("rejects malformed Base URL before each settings action and clears the error after editing", async () => {
    captureCsrfToken({ csrf_token: "unit" });
    const error = domEnv.registerEl("llm-base-url-error", "span", els.llmSetupDetails, { hidden: true });
    const calls = [];
    globalThis.fetch = async (path) => {
      calls.push(path);
      return Response.json({ ok: true, models: [] });
    };
    bindEvents();
    domEnv.win.confirm = () => true;
    const edit = (value) => {
      els.flagBaseUrl.value = value;
      els.flagBaseUrl.dispatchEvent({ type: "input" });
    };
    for (const [action, invalid, path] of [
      [handleSessionStart, "bad address", "/api/session/start"],
      [handleRefreshModels, "ftp://example.invalid", "/api/llm/models"],
      [handleLlmKeySave, "https://example.invalid:99999", "/api/llm/key"],
    ]) {
      els.llmSetupDetails.open = false;
      els.llmApiKeyInput.value = "example";
      edit(invalid);
      await action();
      assert.equal(calls.length, 0);
      assert.equal(els.llmSetupDetails.open, true);
      assert.equal(domEnv.doc.activeElement, els.flagBaseUrl);
      assert.equal(els.flagBaseUrl.getAttribute("aria-invalid"), "true");
      assert.equal(error.hidden, false);
      assert.match(error.textContent, /https/i);
      assert.equal(els.llmApiKeyInput.value, "example");
      for (const value of ["", "http://localhost:8000/v1"]) {
        edit(value);
        assert.equal(error.hidden, true);
        assert.notEqual(els.flagBaseUrl.getAttribute("aria-invalid"), "true");
        els.llmApiKeyInput.value = "example";
        await action();
        assert.equal(calls.shift()?.split("?")[0], path);
        calls.length = 0;
      }
    }
  });

  it("asks once before interrupting an active reply and leaves idle restarts alone", async () => {
    captureCsrfToken({ csrf_token: "unit" });
    const calls = [];
    globalThis.fetch = async (path) => {
      calls.push(path);
      return Response.json({ ok: true });
    };
    const session = store.state.session;
    session.status = "running";
    session.phase = "thinking";
    els.sessionStartBtn.focus();
    const cancel = handleSessionStart();
    const dialog = domEnv.doc.getElementById("qwen-confirm-dialog");
    assert.ok(dialog?.open);
    assert.equal(domEnv.doc.activeElement.id, "qwen-dialog-cancel");
    renderSessionAndBudget();
    dialog.close();
    await cancel;
    assert.equal(domEnv.doc.activeElement?.id, els.sessionStartBtn.id);
    assert.equal(calls.length, 0);
    assert.equal(session.phase, "thinking");
    const restart = handleSessionStart();
    await handleSessionStart();
    domEnv.doc.getElementById("qwen-dialog-confirm").click();
    await restart;
    assert.deepEqual(calls, ["/api/session/start"]);
    session.phase = "idle";
    for (const status of ["running", "stopped"]) {
      session.status = status;
      const start = handleSessionStart();
      assert.equal(domEnv.doc.getElementById("qwen-confirm-dialog"), null);
      await start;
    }
    assert.equal(calls.length, 3);
  });

  it("handleSessionStart, handleRefreshModels, and handleComposerSubmit guard base_url and session state", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-2" }), { status: 200 });
      }
      if (url === "/api/llm/models") {
        return new Response(JSON.stringify({ ok: true, models: ["gpt-4o-mini"] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    // Initialize session flags first so syncDraftFlagsFromState doesn't overwrite user draft changes
    applyState({ state_seq: 1, session: { status: "stopped", flags: { provider: "aimlapi" } } });

    // Unconfirmed custom URL skipped on quiet refresh
    store.draftFlags = {
      provider: "openai",
      model: "gpt-4o-mini",
      base_url: "https://custom.example/v1",
      security: "auto",
    };
    await handleRefreshModels({ quiet: true });
    assert.equal(calls.length, 0);

    // Explicit refresh sends confirm_base_url: true and caches confirmation
    await handleRefreshModels({ quiet: false });
    assert.ok(calls.some((c) => c.url === "/api/llm/models" && c.body?.confirm_base_url === true));
    assert.ok(store.confirmedBaseUrls.has("openai|https://custom.example/v1"));

    // Session start with unconfirmed URL cancels when window.confirm returns false
    store.confirmedBaseUrls.clear();
    domEnv.win.confirm = () => false;
    await handleSessionStart();
    assert.equal(calls.some((c) => c.url === "/api/session/start"), false);

    // Confirmed session start posts confirm_base_url: true
    domEnv.win.confirm = () => true;
    await handleSessionStart();
    assert.ok(calls.some((c) => c.url === "/api/session/start" && c.body?.confirm_base_url === true));

    // Composer /new invokes /api/chat/new even when stopped if messages exist
    store.state.session.status = "stopped";
    store.state.messages = [{ id: "u1", role: "user", content: "hi" }];
    els.composerInput.value = "/new";
    await handleComposerSubmit();
    assert.ok(calls.some((c) => c.url === "/api/chat/new"));
    assert.equal(els.composerInput.value, "");
  });

  it("handleGlobalKeydown blurs editable targets on first Escape without rejecting, then rejects on second Escape", async () => {
    const submitted = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-esc" }), { status: 200 });
      }
      submitted.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.pending_approval = { id: "apr-esc", name: "bash", arguments: "{}" };
    store.approvalAppearedAt = Date.now() - 1000;
    els.flagModel.focus();
    assert.equal(domEnv.doc.activeElement, els.flagModel);

    handleGlobalKeydown({
      key: "Escape",
      target: els.flagModel,
      preventDefault() {},
    });
    await flushMicrotasks();
    assert.equal(domEnv.doc.activeElement, domEnv.doc.body);
    assert.equal(submitted.length, 0);

    handleGlobalKeydown({
      key: "Escape",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await flushMicrotasks();
    assert.equal(submitted.length, 1);
    assert.deepEqual(submitted[0].body, { id: "apr-esc", allow: false });
  });

  it("handleBuildImage formats toast dynamically from health.docker.image", async () => {
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-bld" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    els.toastPolite = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };
    try {
      store.state.health.docker = { building: false, image: "custom/qwen:3.0" };
      await handleBuildImage();
      assert.match(els.toastPolite.textContent, /custom\/qwen:3\.0/);
      assert.equal(els.toastPolite.textContent.includes("qwen-caido:1"), false);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("remembers a provider API key by default, allows one-time use and resets the stored copy", async () => {
    captureCsrfToken({ csrf_token: "unit" });
    const calls = [];
    const baseUrl = "https://example.invalid/v1";
    const flags = { provider: "openai", base_url: baseUrl };
    const llm = { provider: "openai", key_storage: "available" };
    applyState({ state_seq: 1, session: { flags }, health: { llm } });
    bindEvents();
    renderFlags();
    assert.equal(els.llmKeyRememberRow.hidden, false);
    assert.equal(els.llmKeyRemember.checked, true);
    globalThis.fetch = async (path, opts) => {
      assert.equal(path, "/api/llm/key");
      const body = JSON.parse(opts.body);
      calls.push(body);
      const source = body.api_key ? (body.remember ? "saved" : "session") : "none";
      const health = { llm: { ...llm, key_sources: { openai: source }, api_keys_set: { openai: !!body.api_key } } };
      return Response.json({ state: { state_seq: calls.length + 1, session: { flags }, health } });
    };
    els.llmApiKeyInput.value = "unit-example";
    await handleLlmKeySave();
    assert.deepEqual(calls[0], { provider: "openai", api_key: "unit-example", remember: true, base_url: baseUrl });
    assert.equal(els.llmApiKeyInput.value, "");
    assert.equal(els.llmKeyStatus.textContent, "Ключ: сохранён");
    assert.equal(hasActiveLlmApiKey(), true);
    assert.ok(!JSON.stringify(store.state).includes("unit-example"));
    els.llmKeyRemember.checked = false;
    els.llmKeyRemember.dispatchEvent({ type: "change" });
    assert.match(els.llmKeyStorageHint.textContent, /до остановки/);
    els.llmApiKeyInput.value = "unit-once";
    await handleLlmKeySave();
    assert.equal(calls[1].remember, false);
    assert.equal(els.llmKeyStatus.textContent, "Ключ: в памяти");
    els.llmApiKeyInput.value = "draft";
    els.llmKeyClearBtn.focus();
    const cancel = handleLlmKeyClear();
    assert.equal(domEnv.doc.activeElement.id, "qwen-dialog-cancel");
    renderFlags();
    domEnv.doc.activeElement.click();
    await cancel;
    assert.equal(domEnv.doc.activeElement?.id, els.llmKeyClearBtn.id);
    assert.equal(els.llmApiKeyInput.value, "draft");
    assert.equal(calls.length, 2);
    const clear = handleLlmKeyClear();
    await handleLlmKeyClear();
    domEnv.doc.getElementById("qwen-dialog-confirm").click();
    await clear;
    assert.equal(els.llmApiKeyInput.value, "");
    assert.equal(calls.length, 3);
    assert.deepEqual(calls[2], { provider: "openai", api_key: "", remember: true });
    assert.equal(hasActiveLlmApiKey(), false);
  });

  it("disables API key persistence in temporary mode or without a backend", async () => {
    captureCsrfToken({ csrf_token: "unit" });
    const requests = [];
    globalThis.fetch = async (_, opts) => {
      requests.push(JSON.parse(opts.body));
      return Response.json({ ok: true });
    };
    for (const storage of ["temporary", "unavailable"]) {
      store.state.health.llm.key_storage = storage;
      renderFlags();
      assert.ok(els.llmKeyRememberRow.hidden && els.llmKeyRemember.disabled);
      assert.match(els.llmKeyStorageHint.textContent, /до остановки/);
      els.llmApiKeyInput.value = "unit-example";
      await handleLlmKeySave();
    }
    assert.deepEqual(requests.map((body) => body.remember), [false, false]);
  });

  it("handleComposerSubmit blocks chat when API key is missing and handleLlmKeySave/Clear update key state", async () => {
    const calls = [];
    let currentKeySet = false;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-key" }), { status: 200 });
      }
      if (url === "/api/llm/key") {
        currentKeySet = Boolean(body?.api_key);
        return new Response(
          JSON.stringify({
            ok: true,
            state: {
              state_seq: currentKeySet ? 2 : 3,
              session: {
                status: "running",
                phase: "idle",
                flags: { provider: "openai", model: "gpt-4o-mini", base_url: "" },
              },
              health: {
                llm: {
                  ok: currentKeySet,
                  provider: "openai",
                  api_key_set: currentKeySet,
                  key_source: currentKeySet ? "session" : "none",
                  api_keys_set: { aimlapi: false, openai: currentKeySet },
                  key_sources: { aimlapi: "none", openai: currentKeySet ? "session" : "none" },
                },
                docker: { ok: true, image_exists: true },
              },
            },
          }),
          { status: 200 }
        );
      }
      if (url.startsWith("/api/llm/models")) {
        return new Response(JSON.stringify({ ok: true, models: ["gpt-4o-mini"] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    els.toastPolite = domEnv.doc.createElement("div");
    els.toastAssertive = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };

    try {
      applyState({
        state_seq: 1,
        session: {
          status: "running",
          phase: "idle",
          flags: { provider: "openai", model: "gpt-4o-mini", base_url: "" },
        },
        health: {
          llm: {
            ok: false,
            provider: "openai",
            api_key_set: false,
            key_source: "none",
            api_keys_set: { aimlapi: false, openai: false },
            key_sources: { aimlapi: "none", openai: "none" },
          },
        },
      });

      els.composerInput.value = "Проверь эндпоинты";
      await handleComposerSubmit();
      assert.equal(calls.some((c) => c.url === "/api/chat/prompt"), false);
      assert.equal(els.composerInput.value, "Проверь эндпоинты");
      assert.match(els.toastPolite.textContent, /OPENAI_API_KEY/);

      els.llmApiKeyInput.value = "sk-test-secret";
      await handleLlmKeySave();
      assert.equal(els.llmApiKeyInput.value, "");
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/llm/key" &&
            c.body?.provider === "openai" &&
            c.body?.api_key === "sk-test-secret"
        )
      );
      assert.equal(hasActiveLlmApiKey(), true);
      assert.equal(els.composerKeyWarning.hidden, true);
      assert.equal(els.llmKeyRequiredHint.hidden, true);

      await handleComposerSubmit();
      assert.ok(
        calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "Проверь эндпоинты")
      );
      assert.equal(els.composerInput.value, "");

      await handleLlmKeyClear();
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/llm/key" &&
            c.body?.provider === "openai" &&
            c.body?.api_key === ""
        )
      );
      assert.equal(hasActiveLlmApiKey(), false);
      assert.equal(els.composerKeyWarning.hidden, false);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("ignores Enter during approval, accepts Y/N inside approvalJsonDetails, enforces pre-load scope guards, no_cache build, cancel turn, and auth banner", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-ctrl" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    els.toastPolite = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };

    try {
      // Pre-initialStateLoaded guards keep scope editor disabled and prevent modal open
      store.initialStateLoaded = false;
      renderScopeCard();
      renderMessages();
      assert.equal(els.editScopeBtn.disabled, true);
      assert.equal(els.emptyScopeBtn.disabled, true);
      openScopeModal();
      assert.equal(els.scopeModal.hidden, true);

      store.initialStateLoaded = true;
      renderAll();
      assert.equal(els.editScopeBtn.disabled, false);
      assert.equal(els.emptyScopeBtn.disabled, false);

      // Auth banner reflects store.authFailed
      store.authFailed = true;
      renderAuthBanner();
      assert.equal(els.authErrorBanner.hidden, false);
      store.authFailed = false;
      renderAuthBanner();
      assert.equal(els.authErrorBanner.hidden, true);

      // Enter must NOT approve, while 'y'/'н' inside approvalJsonDetails MUST approve
      store.state.pending_approval = { id: "apr-details", name: "bash", arguments: '{"cmd":"id"}' };
      store.approvalAppearedAt = Date.now() - 1000;
      handleGlobalKeydown({ key: "Enter", target: domEnv.doc.body, preventDefault() {} });
      await flushMicrotasks();
      assert.equal(calls.some((c) => c.url === "/api/chat/approve"), false);

      handleGlobalKeydown({ key: "y", target: els.approvalJsonDetails, preventDefault() {} });
      await flushMicrotasks();
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/chat/approve" &&
            c.body?.id === "apr-details" &&
            c.body?.allow === true
        )
      );

      // handleBuildImage respects #build-no-cache checkbox
      store.state.health.docker = { building: false, image: "custom/qwen:4.0" };
      els.buildNoCache.checked = true;
      await handleBuildImage();
      assert.ok(calls.some((c) => c.url === "/api/build" && c.body?.no_cache === true));

      // handleCancelTurn posts /api/chat/cancel during active phase
      store.state.session.status = "running";
      store.state.session.phase = "running_tool";
      await handleCancelTurn();
      assert.ok(calls.some((c) => c.url === "/api/chat/cancel"));
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("collectFlagsPayload converts empty numeric inputs to null, preserves 0, and wires Continue/Retry prompt actions", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-act" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const emptyPayload = collectFlagsPayload({
      provider: "openai",
      max_steps: "",
      read_timeout: " ",
      max_tokens: null,
      history_limit: undefined,
      token_limit: "",
      temperature: "0",
      host_network: true,
      local_llm_uds: true,
    });
    assert.equal(emptyPayload.max_steps, null);
    assert.equal(emptyPayload.read_timeout, null);
    assert.equal(emptyPayload.max_tokens, null);
    assert.equal(emptyPayload.history_limit, null);
    assert.equal(emptyPayload.token_limit, null);
    assert.equal(emptyPayload.temperature, 0);
    assert.equal(emptyPayload.host_network, true);
    assert.equal(emptyPayload.local_llm_uds, true);

    bindEvents();
    els.flagMaxSteps.value = "450";
    els.flagMaxSteps.dispatchEvent({ type: "input" });
    assert.equal(store.draftFlags.max_steps, 450);
    els.flagMaxSteps.value = "";
    els.flagMaxSteps.dispatchEvent({ type: "change" });
    assert.equal(store.draftFlags.max_steps, null);

    els.flagHostNetwork.checked = true;
    els.flagHostNetwork.dispatchEvent({ type: "change" });
    els.flagLocalLlmUds.checked = true;
    els.flagLocalLlmUds.dispatchEvent({ type: "change" });
    assert.equal(store.draftFlags.host_network, true);
    assert.equal(store.draftFlags.local_llm_uds, true);

    store.state.session.status = "running";
    store.state.session.phase = "idle";
    store.state.health.llm = {
      ok: true,
      provider: "aimlapi",
      api_key_set: true,
      key_source: "session",
      api_keys_set: { aimlapi: true, openai: false },
      key_sources: { aimlapi: "session", openai: "none" },
    };

    await handleContinueTurn();
    assert.ok(calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "продолжай"));

    await handleRetryPrompt("Повтори проверку");
    assert.ok(calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "Повтори проверку"));
  });

  it("hardens Bypass toggle with two-step confirmation, Escape disarm, and main-pane banner, plus approval keyboard ergonomics and pre-flight readiness", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-harden" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    // 1. Pre-flight readiness & stopped prompt chips (F3)
    store.initialStateLoaded = true;
    store.state.session.status = "stopped";
    store.state.scope.content = "# Scope\nЦель: https://example.test/app";
    store.state.health = {
      llm: { ok: false, provider: "aimlapi", api_key_set: false, key_source: "none", detail: "" },
      docker: { ok: false, image_exists: false, image: "qwen:1", detail: "Docker daemon unavailable" },
    };
    renderAll();
    assert.equal(els.emptyPrompts.hidden, false);
    assert.match(els.emptyPromptsLabel.textContent, /Подготовить первый запрос/);
    assert.ok(els.readinessKey.classList.contains("is-warn"));
    assert.ok(els.readinessDocker.classList.contains("is-err"));
    assert.match(els.readinessScopeText.textContent, /https:\/\/example\.test\/app/);
    assert.ok(els.healthDockerDetail.classList.contains("is-err"));
    assert.equal(els.healthLlmFocusBtn.hidden, false);

    // 2. Two-step Bypass arming + Escape disarm + persistent main-pane banner (F2)
    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, true);
    assert.equal(els.composerBypassText.textContent, "Подтвердить Bypass?");
    assert.ok(els.composerBypassBtn.classList.contains("is-confirming"));
    assert.equal(calls.some((c) => c.url === "/api/session/bypass"), false);

    handleGlobalKeydown({ key: "Escape", target: domEnv.doc.body, preventDefault() {} });
    assert.equal(store.bypassConfirmPending, false);
    assert.equal(els.composerBypassText.textContent, "Bypass: ВЫКЛ");

    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, true);
    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, false);
    assert.ok(calls.some((c) => c.url === "/api/session/bypass" && c.body?.enabled === true));
    assert.equal(els.composerBypassBanner.hidden, false);

    // Disabling Bypass happens immediately in one click
    await handleComposerBypassClick();
    assert.ok(calls.some((c) => c.url === "/api/session/bypass" && c.body?.enabled === false));
    assert.equal(els.composerBypassBanner.hidden, true);

    // 3. Approval Esc inside open #approval-json-details closes details first; Y works on sidebar button focus (F5)
    store.state.pending_approval = { id: "apr-harden", name: "bash", arguments: '{"command":"ls"}' };
    store.approvalAppearedAt = Date.now() - 1000;
    els.approvalJsonDetails.open = true;
    const jsonChild = domEnv.doc.createElement("pre");
    els.approvalJsonDetails.appendChild(jsonChild);
    handleGlobalKeydown({ key: "Escape", target: jsonChild, preventDefault() {} });
    await flushMicrotasks();
    assert.equal(els.approvalJsonDetails.open, false);
    assert.equal(calls.some((c) => c.url === "/api/chat/approve"), false);

    handleGlobalKeydown({ key: "y", target: els.sessionStartBtn, preventDefault() {} });
    await flushMicrotasks();
    assert.ok(
      calls.some(
        (c) => c.url === "/api/chat/approve" && c.body?.id === "apr-harden" && c.body?.allow === true
      )
    );
  });

  it("polish covers Russian pluralization, logs modal focus & empty state, mobile drawer ARIA, and assistant reply copy", async () => {
    assert.equal(formatRuPlural(1, "строка", "строки", "строк"), "строка");
    assert.equal(formatRuPlural(2, "строка", "строки", "строк"), "строки");
    assert.equal(formatRuPlural(5, "строка", "строки", "строк"), "строк");
    assert.equal(formatRuPlural(11, "строка", "строки", "строк"), "строк");
    assert.equal(formatRuPlural(21, "строка", "строки", "строк"), "строка");

    // 1. Logs modal empty state & active filter tab initial focus (F12)
    store.state.logs = [];
    store.logSources = new Set(["all"]);
    openModal(els.logsModal);
    assert.match(els.logsStream.textContent, /события контейнеров, сборки образа и сервера/);
    const activeTab = els.logsFilterBar.querySelector('[aria-selected="true"]');
    assert.ok(activeTab);
    assert.equal(domEnv.doc.activeElement, activeTab);
    closeModal(els.logsModal);

    // 2. Mobile drawer sets role="dialog" and aria-modal="true" only when open (F6)
    const origMatchMedia = domEnv.win.matchMedia;
    domEnv.win.matchMedia = () => ({ matches: true, addEventListener() {} });
    try {
      initSidebarResponsiveness();
      openMobileSidebar();
      assert.equal(els.sidebar.getAttribute("role"), "dialog");
      assert.equal(els.sidebar.getAttribute("aria-modal"), "true");
      closeMobileSidebar({ restoreFocus: false });
      assert.equal(els.sidebar.getAttribute("role"), null);
      assert.equal(els.sidebar.getAttribute("aria-modal"), null);
    } finally {
      domEnv.win.matchMedia = origMatchMedia;
      initSidebarResponsiveness();
    }

    // 3. Assistant reply copy button hidden while streaming, visible when complete, + plural tool lines (F13, F14)
    const copiedTexts = [];
    const origClipboard = globalThis.navigator.clipboard;
    globalThis.navigator.clipboard = {
      async writeText(text) {
        copiedTexts.push(text);
      },
    };
    try {
      store.state.messages = [
        { id: "m-stream", role: "assistant", content: "Partial text", streaming: true },
        { id: "m-done", role: "assistant", content: "Final answer", truncated: true, streaming: false },
        { id: "m-tool", role: "tool", name: "bash", content: "line1\nline2", approved: true },
      ];
      renderMessages();
      const cards = els.messagesList.children;
      const streamCopy = cards[0].querySelector(".msg-copy-btn");
      const doneCopy = cards[1].querySelector(".msg-copy-btn");
      assert.equal(streamCopy.hidden, true);
      assert.equal(doneCopy.hidden, false);
      assert.match(cards[1].textContent, /сокращено/);
      assert.match(cards[2].textContent, /2 строки/);
      doneCopy.click();
      await flushMicrotasks();
      assert.deepEqual(copiedTexts, ["Final answer"]);
    } finally {
      globalThis.navigator.clipboard = origClipboard;
    }
  });

  it("copies filtered logs with formatted timestamps via #logs-copy-btn without ReferenceError (P0)", async () => {
    const copiedTexts = [];
    const origClipboard = globalThis.navigator.clipboard;
    globalThis.navigator.clipboard = {
      async writeText(text) {
        copiedTexts.push(text);
      },
    };
    try {
      bindEvents();
      const ts = 1700000000;
      store.activeLogFilter = "mcp";
      store.state.logs = [
        { ts, source: "server", text: "ignore me" },
        { ts, source: "mcp", text: "browser ready" },
      ];
      els.logsCopyBtn.click();
      await flushMicrotasks();
      assert.deepEqual(copiedTexts, [`${formatTimestamp(ts)} [mcp] browser ready`]);
    } finally {
      globalThis.navigator.clipboard = origClipboard;
    }
  });
});

describe("assessment_checks.js", () => {
  it("flags insecure HTTP headers and cookies", () => {
    const res = runAssessmentChecks(
      "http",
      [
        "HTTP/1.1 200 OK",
        "Content-Type: text/html; charset=utf-8",
        "Set-Cookie: sid=abc; Path=/",
        "",
        "<html></html>",
      ].join("\r\n")
    );
    const rules = new Set(res.map((f) => f.rule));
    assert.ok(rules.has("http.csp"));
    assert.ok(rules.has("http.frame-protection"));
    assert.ok(rules.has("http.nosniff"));
    assert.ok(rules.has("http.cookie-secure"));
    assert.ok(rules.has("http.cookie-httponly"));
  });

  it("flags insecure docker inspect config", () => {
    const payload = JSON.stringify([
      {
        Config: { User: "root" },
        HostConfig: {
          Privileged: true,
          NetworkMode: "host",
          CapAdd: ["SYS_ADMIN"],
          SecurityOpt: ["apparmor=unconfined"],
          ReadonlyRootfs: false,
        },
        Mounts: [{ Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock" }],
      },
    ]);
    const rules = new Set(runAssessmentChecks("docker", payload).map((f) => f.rule));
    assert.ok(rules.has("docker.privileged"));
    assert.ok(rules.has("docker.host-namespace"));
    assert.ok(rules.has("docker.capabilities"));
    assert.ok(rules.has("docker.unconfined"));
    assert.ok(rules.has("docker.daemon-socket"));
    assert.ok(rules.has("docker.writable-root"));
    assert.ok(rules.has("docker.root-user"));
  });

  it("flags risky package.json dependencies and Python source patterns", () => {
    const pkgFindings = runAssessmentChecks(
      "dependencies",
      JSON.stringify({
        dependencies: { lodash: "latest" },
        scripts: { postinstall: "node setup.js" },
      })
    );
    const pkgRules = new Set(pkgFindings.map((f) => f.rule));
    assert.ok(pkgRules.has("deps.floating-version"));
    assert.ok(pkgRules.has("deps.install-lifecycle"));
    assert.ok(pkgRules.has("deps.package-manager"));

    const pyFindings = runAssessmentChecks(
      "source",
      [
        "# app.run(debug=True)",
        "requests.get('https://example.com', verify=False)",
        "app.run(host='0.0.0.0', debug=True)",
      ].join("\n")
    );
    const pyRules = new Set(pyFindings.map((f) => f.rule));
    assert.ok(pyRules.has("source.python.debug"));
    assert.ok(pyRules.has("source.python.tls-verification"));
    assert.ok(pyRules.has("source.python.bind-all-interfaces"));
  });

  it("enforces unified 512 KiB UTF-8 byte limit on multi-byte Russian input", () => {
    assert.equal(MAX_ARTIFACT_BYTES, 512 * 1024);
    assert.equal(utf8ByteLength("Привет"), 12);

    const russianOverByteLimit = `# ${"А".repeat(300 * 1024)}`;
    assert.ok(russianOverByteLimit.length < MAX_ARTIFACT_BYTES);
    assert.ok(utf8ByteLength(russianOverByteLimit) > MAX_ARTIFACT_BYTES);
    assert.throws(() => runAssessmentChecks("source", russianOverByteLimit), /512 КиБ/);

    const asciiUnderLimit = `# ${"A".repeat(300 * 1024)}`;
    assert.deepEqual(runAssessmentChecks("source", asciiUnderLimit), []);
  });

  it("attaches accurate CWE and OWASP API tags to local HTTP, Docker, deps, and source findings", () => {
    const httpFindings = runAssessmentChecks(
      "http",
      "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n<html></html>"
    );
    const byHttpRule = Object.fromEntries(httpFindings.map((f) => [f.rule, f]));
    assert.equal(byHttpRule["http.csp"].owasp_api, "API8:2023");
    assert.equal(byHttpRule["http.csp"].cwe, "CWE-693");
    assert.equal(byHttpRule["http.frame-protection"].cwe, "CWE-1021");
    assert.equal(byHttpRule["http.cookie-secure"].cwe, "CWE-614");
    assert.equal(byHttpRule["http.cookie-httponly"].cwe, "CWE-1004");

    const dockerFindings = runAssessmentChecks(
      "docker",
      JSON.stringify([
        {
          Config: { User: "root" },
          HostConfig: { Privileged: true, SecurityOpt: ["apparmor=unconfined"] },
          Mounts: [{ Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock" }],
        },
      ])
    );
    const byDockerRule = Object.fromEntries(dockerFindings.map((f) => [f.rule, f]));
    assert.equal(byDockerRule["docker.privileged"].cwe, "CWE-250");
    assert.equal(byDockerRule["docker.unconfined"].cwe, "CWE-693");
    assert.equal(byDockerRule["docker.daemon-socket"].cwe, "CWE-732");

    const depsFindings = runAssessmentChecks(
      "dependencies",
      JSON.stringify({ dependencies: { pkg: "*" }, scripts: { postinstall: "sh x" } })
    );
    const byDepRule = Object.fromEntries(depsFindings.map((f) => [f.rule, f]));
    assert.equal(byDepRule["deps.floating-version"].cwe, "CWE-1104");
    assert.equal(byDepRule["deps.install-lifecycle"].cwe, "CWE-829");

    const pyFindings = runAssessmentChecks(
      "source",
      "requests.get(u, verify=False)\napp.run(host='0.0.0.0', debug=True)"
    );
    const byPyRule = Object.fromEntries(pyFindings.map((f) => [f.rule, f]));
    assert.equal(byPyRule["source.python.tls-verification"].cwe, "CWE-295");
    assert.equal(byPyRule["source.python.debug"].cwe, "CWE-489");
    assert.equal(byPyRule["source.python.bind-all-interfaces"].cwe, "CWE-1327");
  });
});

describe("assessment.js", () => {
  let domEnv;

  beforeEach(() => {
    resetTransportStateForTest();
    domEnv = installMockDom({ search: "?token=cookieless-tok", cookieEnabled: false });
    installAssessmentDom(domEnv);
  });

  afterEach(() => {
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
  });

  it("validates reports, SARIF imports, active payloads, and retest rule mappings", () => {
    const valid = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "staging.example.org", scope: "" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "Missing CSP",
          evidence: "GET /",
          recommendation: "Add CSP",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
          outcomes: [{ scenario: "headers", status: "finding", detail: "Находок: 1" }],
        },
      ],
    });
    assert.equal(valid.findings.length, 1);
    assert.throws(() => checkedReport({ version: 2 }), /версии 1/);

    const imported = sarifFindings({
      version: "2.1.0",
      runs: [
        {
          results: [
            { kind: "pass", message: { text: "ignored" } },
            {
              ruleId: "xss",
              level: "error",
              message: { text: "Reflected XSS\ndetails" },
              locations: [{ physicalLocation: { region: { startLine: 14 } } }],
            },
          ],
        },
      ],
    });
    assert.equal(imported.length, 1);
    assert.equal(imported[0].severity, "high");
    assert.ok(imported[0].evidence.startsWith("Строка 14."));

    const payload = buildActivePayload({
      url: "https://staging.example.org/search",
      methodValue: "POST:json",
      parameter: " filter.q ",
      body: '{"filter":{"q":"1"}}',
      scenarios: ["reflection"],
      delayMs: "300",
    });
    assert.equal(payload.request_method, "POST");
    assert.equal(payload.parameter_location, "json");
    assert.equal(payload.parameter, "filter.q");
    assert.equal(payload.delay_ms, 300);

    assert.equal(getRetestScenario("active.csp"), "headers");
    assert.equal(getRetestScenario("api.jwt-none"), "jwt_none");
    assert.equal(getRetestScenario("active.access-comparison"), "access");
    assert.equal(getRetestScenario("active.function-access"), "access");
    assert.equal(getRetestScenario("api.rate-limit-missing"), "rate_limit");
    assert.equal(getRetestScenario("api.ssrf-surface"), "ssrf_probe");
    assert.equal(getRetestScenario("api.openapi-drift"), "openapi_inventory");
    assert.equal(getRetestScenario("api.undocumented-fields"), "openapi_inventory");
    assert.equal(getRetestScenario("api.graphql-suggestions"), "graphql_schema");
    assert.equal(getRetestScenario("api.graphql-batching"), "graphql_schema");
    assert.equal(getRetestScenario("api.debug-error"), "json_exposure");

    assert.equal(parseQueueDelayMs(""), 0);
    assert.equal(parseQueueDelayMs("0"), 0);
    assert.equal(parseQueueDelayMs("250"), 250);
    assert.equal(parseQueueDelayMs("2000"), 2000);
    for (const bad of ["-1", "2001", "12.5", "abc"]) {
      assert.throws(() => parseQueueDelayMs(bad), /0 до 2000/);
    }
  });

  it("sendAssessment supports cookieless X-Qwen-Token + CSRF and non-JSON error responses", async () => {
    initAuthToken();
    const seen = [];
    const res = await sendAssessment(
      { url: "https://staging.example.org/", scenarios: ["headers"] },
      {
        fetchImpl: async (url, init = {}) => {
          seen.push({ url, headers: init.headers });
          if (url === "/api/state") {
            return new Response(JSON.stringify({ csrf_token: "csrf-a1" }), { status: 200 });
          }
          return new Response(JSON.stringify({ results: [], findings: [], requests: 1 }), { status: 200 });
        },
      }
    );
    assert.equal(res.requests, 1);
    assert.equal(seen[0].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(seen[1].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(seen[1].headers["X-Qwen-CSRF"], "csrf-a1");

    // Non-JSON 502 HTML error response must not throw SyntaxError
    await assert.rejects(
      () =>
        sendAssessment(
          { url: "https://staging.example.org/", scenarios: ["headers"] },
          {
            fetchImpl: async (url) => {
              if (url === "/api/state") {
                return new Response(JSON.stringify({ csrf_token: "csrf-a1" }), { status: 200 });
              }
              return new Response("<html><body>502 Bad Gateway</body></html>", { status: 502 });
            },
          }
        ),
      (err) => {
        assert.equal(err.message, "Ошибка HTTP 502");
        assert.equal(err.status, 502);
        return true;
      }
    );

    // 403 on /api/state produces explicit session-token message
    await assert.rejects(
      () =>
        sendAssessment(
          { url: "https://staging.example.org/", scenarios: ["headers"] },
          {
            fetchImpl: async () => new Response("Forbidden", { status: 403 }),
          }
        ),
      /Не удалось получить токен сессии/
    );
  });

  it("assessment UI retest switches POST to GET for GET-only rules and never leaks retestFindingId", async () => {
    const sentPayloads = [];
    let activeResolvers = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-dom" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        return new Response(JSON.stringify({ ok: true, cancelling: false }), { status: 200 });
      }
      const body = JSON.parse(init.body);
      sentPayloads.push(body);
      if (sentPayloads.length === 1) {
        return new Response(
          JSON.stringify({
            requests: 1,
            results: [{ scenario: "headers", status: "finding", detail: "Находок: 1" }],
            findings: [
              {
                rule: "active.csp",
                severity: "medium",
                title: "HTML без CSP",
                evidence: "GET /",
                recommendation: "Add CSP",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Promise((resolve) => activeResolvers.push(resolve));
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    // Create an asset
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Submit initial active check that records active.csp finding
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await flushMicrotasks();

    const savedBefore = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedBefore.report.findings.length, 1);
    assert.equal(savedBefore.report.findings[0].status, "open");

    // 1. Failing HTML5 URL validation during retest must NOT leak retestFindingId
    const urlInput = domEnv.byId.get("assessment-active-url");
    urlInput.value = "not-a-valid-url";
    const retestBtn = domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn");
    assert.ok(retestBtn);
    retestBtn.click();
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /корректный HTTP\(S\) URL/);

    // Fix URL, run an unrelated reflection check -> active.csp finding MUST remain 'open'
    urlInput.value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-active-parameter").value = "q";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await flushMicrotasks();
    // While in flight, retest button must be disabled!
    assert.equal(
      domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").disabled,
      true
    );
    activeResolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 2,
          results: [{ scenario: "reflection", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await flushMicrotasks();

    const savedMid = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedMid.report.findings[0].status, "open");
    assert.equal(
      domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").disabled,
      false
    );

    // 2. Switch method to POST:json, then click retest on GET-only active.csp -> auto-switches to GET:query
    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "POST:json";
    methodEl.dispatchEvent(new Event("change"));
    const headersCb = domEnv.byId
      .get("assessment-active-form")
      .querySelectorAll('input[name="scenario"]')
      .find((c) => c.value === "headers");
    assert.equal(headersCb.disabled, true);

    domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").click();
    assert.equal(methodEl.value, "GET:query");
    assert.equal(headersCb.disabled, false);
    assert.equal(headersCb.checked, true);
    await flushMicrotasks();

    activeResolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "headers", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await flushMicrotasks();

    const savedAfter = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedAfter.report.findings[0].status, "verified");
    assert.equal(sentPayloads[2].request_method, "GET");
    assert.deepEqual(sentPayloads[2].scenarios, ["headers"]);
  });

  it("assessment queue validates delay 0..2000, supports pause + cancel unlock, and resets method on asset switch", async () => {
    let runCalls = 0;
    let cancelCalls = 0;
    let resolveFirst = null;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-q" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        cancelCalls += 1;
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      runCalls += 1;
      return new Promise((resolve) => {
        resolveFirst = resolve;
      });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    const assetNameEl = domEnv.byId.get("assessment-asset-name");
    assetNameEl.value = "https://staging.example.org/a1";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    assetNameEl.value = "https://staging.example.org/a2";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "POST:json";
    methodEl.dispatchEvent(new Event("change"));
    const headersCb = domEnv.byId
      .get("assessment-active-form")
      .querySelectorAll('input[name="scenario"]')
      .find((c) => c.value === "headers");
    assert.equal(headersCb.disabled, true);

    const assetSelect = domEnv.byId.get("assessment-asset");
    assetSelect.value = assetSelect.children[0].value;
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(methodEl.value, "GET:query");
    assert.equal(headersCb.disabled, false);

    headersCb.checked = true;
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/a1/1\nhttps://staging.example.org/a1/2";
    domEnv.byId.get("assessment-active-delay").value = "3000";
    const startBtn = domEnv.byId.get("assessment-active-start-queue");
    startBtn.click();
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /0 до 2000 мс/);
    assert.equal(runCalls, 0);
    assert.equal(startBtn.disabled, false);

    domEnv.byId.get("assessment-active-delay").value = "0";
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelBtn = domEnv.byId.get("assessment-active-cancel-queue");
    const activeSubmitBtn = domEnv.byId.get("assessment-active-form").querySelector('button[type="submit"]');
    const accessSubmitBtn = domEnv.byId.get("assessment-access-form").querySelector('button[type="submit"]');

    startBtn.click();
    await flushMicrotasks();
    assert.equal(runCalls, 1);
    assert.equal(startBtn.disabled, true);
    assert.equal(pauseBtn.disabled, false);
    assert.equal(cancelBtn.disabled, false);
    assert.equal(activeSubmitBtn.disabled, true);
    assert.equal(accessSubmitBtn.disabled, true);

    pauseBtn.click();
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, false);
    assert.equal(cancelBtn.disabled, false);

    resolveFirst(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "headers", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await flushMicrotasks();
    assert.equal(runCalls, 1);

    cancelBtn.click();
    await flushMicrotasks();
    assert.equal(cancelCalls, 1);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Серия отменена после 1 проверок/);
    assert.equal(startBtn.disabled, false);
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(activeSubmitBtn.disabled, false);
    assert.equal(accessSubmitBtn.disabled, false);
  });

  it("syncs theme across tabs via utils.js storage listener and parses BOM/bounded JSON via readJsonFile", async () => {
    initAssessmentPage({ initAuth: false });
    const toggleBtn = domEnv.byId.get("assessment-theme-toggle");
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "dark");
    assert.equal(toggleBtn.getAttribute("aria-label"), "Включить светлую тему");

    // Cross-tab localStorage update via storage event syncs DOM and toggle button label
    domEnv.win.dispatchEvent({
      type: "storage",
      key: THEME_STORAGE_KEY,
      newValue: "light",
    });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "light");
    assert.equal(domEnv.doc.documentElement.dataset.theme, "light");
    assert.equal(toggleBtn.getAttribute("aria-label"), "Включить тёмную тему");

    // toggleTheme updates back to dark and persists to localStorage
    toggleTheme({ toggleBtn });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "dark");
    assert.equal(domEnv.localStore.getItem(THEME_STORAGE_KEY), "dark");

    // Standalone utils.js initTheme also binds clean listener
    initTheme({ toggleBtn });
    domEnv.win.dispatchEvent({ type: "storage", key: THEME_STORAGE_KEY, newValue: "light" });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "light");

    // readJsonFile strips UTF-8 BOM and enforces size limit
    const parsed = await readJsonFile({
      size: 16,
      async text() {
        return '\uFEFF{"version":1,"ok":true}';
      },
    });
    assert.deepEqual(parsed, { version: 1, ok: true });
    await assert.rejects(
      () =>
        readJsonFile(
          {
            size: 2049,
            async text() {
              return "{}";
            },
          },
          1024
        ),
      /1 КиБ/
    );
  });

  it("cancelAssessment sends X-Qwen-Token + X-Qwen-CSRF to POST /api/assessment/cancel", async () => {
    initAuthToken();
    const calls = [];
    const res = await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        calls.push({ url, method: init.method, headers: init.headers, body: init.body });
        if (url === "/api/state") {
          return new Response(JSON.stringify({ csrf_token: "csrf-cancel-1" }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      },
    });
    assert.deepEqual(res, { ok: true, cancelling: true });
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, "/api/assessment/cancel");
    assert.equal(calls[1].method, "POST");
    assert.equal(calls[1].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(calls[1].headers["X-Qwen-CSRF"], "csrf-cancel-1");

    // Second call reuses captured CSRF token without extra /api/state fetch
    await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        calls.push({ url, method: init.method, headers: init.headers });
        return new Response(JSON.stringify({ ok: true, cancelling: false }), { status: 200 });
      },
    });
    assert.equal(calls.length, 3);
    assert.equal(calls[2].url, "/api/assessment/cancel");
    assert.equal(calls[2].headers["X-Qwen-CSRF"], "csrf-cancel-1");
  });

  it("renders inconclusive status cleanly and avoids false verified on inconclusive retest", async () => {
    const reportWithInconclusive = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 0,
          summary: "api",
          outcomes: [{ scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401" }],
        },
      ],
    });
    assert.equal(reportWithInconclusive.checks[0].outcomes[0].status, "inconclusive");

    let step = 0;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-inc" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      step += 1;
      if (step === 1) {
        return new Response(
          JSON.stringify({
            requests: 2,
            results: [{ scenario: "jwt_none", status: "finding", detail: "GET HTTP 200/200" }],
            findings: [
              {
                rule: "api.jwt-none",
                severity: "medium",
                title: "Unsigned JWT accepted",
                evidence: "GET /api/me",
                recommendation: "Reject alg=none",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 429; rate limited" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/me";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "jwt_none";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();

    // Retest returns inconclusive (HTTP 429) -> must display неопределённо and keep finding open
    domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").click();
    await flushMicrotasks();

    assert.match(domEnv.byId.get("assessment-api-results").textContent, /неопределённо/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /неопределённо · GET HTTP 429/);
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.findings[0].status, "open");
  });

  it("authenticates cookieless /assessment via BroadcastChannel in-memory and supports reauth banner on 403/missing token", async () => {
    // 1. Cookieless new tab without ?token= or sessionStorage recovers token from workbench peer in-memory only
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installAssessmentDom(domEnv);

    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.addEventListener("message", (ev) => {
      if (ev.data?.type === "auth-token-request") {
        peer.postMessage({
          type: "auth-token-response",
          requestId: ev.data.requestId,
          token: "peer-mem-token",
        });
      }
    });

    const sseHeadersSeen = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/events") {
        sseHeadersSeen.push(init.headers);
        return new Response("", { status: 200 });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-ok" }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    assert.equal(getAuthToken(), "peer-mem-token");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(domEnv.localStore.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, true);
    assert.equal(sseHeadersSeen[0]["X-Qwen-Token"], "peer-mem-token");
    peer.close();

    // 2. When no peer responds in cookieless mode, auth banner opens and #assessment-reauth-form recovers
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installAssessmentDom(domEnv);

    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        if (init.headers["X-Qwen-Token"] === "valid-manual-tok") {
          return new Response(JSON.stringify({ csrf_token: "csrf-reauth" }), { status: 200 });
        }
        return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
      }
      if (url === "/api/events") {
        sseHeadersSeen.push(init.headers);
        return new Response("", { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };

    const pageNoPeer = initAssessmentPage({ initAuth: true });
    await pageNoPeer.syncReady;
    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, false);

    domEnv.byId.get("assessment-reauth-token-input").value = "valid-manual-tok";
    domEnv.byId.get("assessment-reauth-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();

    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, true);
    assert.equal(getAuthToken(), "valid-manual-tok");
    assert.equal(getCsrfToken(), "csrf-reauth");
    assert.equal(sseHeadersSeen.at(-1)["X-Qwen-Token"], "valid-manual-tok");
  });

  it("syncs source === 'chat' assessments live via SSE + BroadcastChannel, auto-creates asset, and deduplicates run_id", async () => {
    const encoder = new TextEncoder();
    const startedEvent = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://api.staging.example.org/v1/users?token=[REDACTED]",
      access_kind: null,
      scenarios: [],
      checks: ["json_exposure", "jwt_none"],
      status: "running",
      timestamp: "2026-12-06T12:10:00.000Z",
    };
    const finishedEvent = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://api.staging.example.org/v1/users",
      access_kind: null,
      scenarios: [],
      checks: ["json_exposure", "jwt_none"],
      results: [
        { scenario: "json_exposure", status: "finding", detail: "GET HTTP 200; JSON: да; подозрительных имён: 1" },
        { scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401" },
      ],
      findings: [
        {
          rule: "api.sensitive-fields",
          severity: "info",
          title: "Ответ JSON содержит потенциально чувствительные поля",
          evidence: "GET /v1/users: HTTP 200; имена полей: password_hash",
          recommendation: "Ограничьте выдачу полей.",
        },
      ],
      requests: 2,
      status: "completed",
      error: null,
      timestamp: "2026-12-06T12:10:02.000Z",
    };
    const uiEvent = {
      ...finishedEvent,
      run_id: "ui-run-99",
      source: "ui",
    };

    const sseBody = new ReadableStream({
      start(controller) {
        controller.enqueue(
          encoder.encode(
            `event: assessment_started\ndata: ${JSON.stringify(startedEvent)}\n\n` +
              `event: assessment_finished\ndata: ${JSON.stringify(finishedEvent)}\n\n` +
              `event: assessment_finished\ndata: ${JSON.stringify(uiEvent)}\n\n`
          )
        );
        controller.close();
      },
    });

    globalThis.fetch = async (url) => {
      if (url === "/api/events") {
        return new Response(sseBody, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-sync" }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    // Also deliver the exact same run_id over BroadcastChannel -> must deduplicate cleanly
    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.postMessage({
      type: "sse-assessment-event",
      eventName: "assessment_finished",
      payload: finishedEvent,
    });
    await flushMicrotasks();

    // Second chat run on same origin with path -> must match existing asset instead of creating duplicate
    peer.postMessage({
      type: "sse-assessment-event",
      eventName: "assessment_finished",
      payload: {
        ...finishedEvent,
        run_id: "chat-run-43",
        url: "https://api.staging.example.org/v2/profile",
        findings: [],
        results: [{ scenario: "jwt_none", status: "clear", detail: "GET HTTP 200/401" }],
      },
    });
    await flushMicrotasks();
    peer.close();

    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.assets.length, 1);
    assert.equal(saved.report.assets[0].name, "https://api.staging.example.org");
    assert.equal(saved.report.findings.length, 1);
    assert.equal(saved.report.findings[0].rule, "api.sensitive-fields");
    assert.equal(saved.report.checks.length, 2);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /api\.sensitive-fields/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /неопределённо · GET HTTP 401\/401/);
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /Синхронизация из чата/);
    assert.deepEqual(
      findMatchingAsset(saved.report.assets, "https://api.staging.example.org/other")?.id,
      saved.report.assets[0].id
    );
    assert.ok(normalizeChatAssessmentEvent(finishedEvent));
  });

  it("preserves credentials and bodies on validation/400/409 errors, validates MAX_CHECKS on access/api forms, and syncs rename + delay + in-memory profiles", async () => {
    let runMode = "400";
    const apiPayloads = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-p1" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      apiPayloads.push(JSON.parse(init.body));
      if (runMode === "400") {
        return new Response(JSON.stringify({ error: "Плохой запрос теста" }), { status: 400 });
      }
      if (runMode === "409") {
        return new Response(JSON.stringify({ error: "Другая проверка уже выполняется." }), { status: 409 });
      }
      return new Response(
        JSON.stringify({
          requests: 2,
          results: [{ scenario: "rate_limit", status: "clear", detail: "OK" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/v1";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/v1");
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/v1");
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/v1");

    // Rename asset syncs all three URL inputs
    domEnv.win.prompt = () => "https://staging.example.org/v2";
    domEnv.byId.get("assessment-rename-asset").click();
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/v2");
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/v2");
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/v2");

    // Sync delay across active, access, and api forms
    const apiDelay = domEnv.byId.get("assessment-api-delay");
    apiDelay.value = "450";
    apiDelay.dispatchEvent({ type: "input" });
    assert.equal(domEnv.byId.get("assessment-active-delay").value, "450");
    assert.equal(domEnv.byId.get("assessment-access-delay").value, "450");

    // In-memory credential profiles (Admin / User A / User B) never touch sessionStorage/localStorage
    const roleSelect = domEnv.byId.get("assessment-profile-role");
    roleSelect.value = "admin";
    domEnv.byId.get("assessment-profile-auth").value = "Bearer admin-mem-tok";
    domEnv.byId.get("assessment-profile-cookie").value = "sid=admin-mem";
    domEnv.byId.get("assessment-profile-save").click();

    roleSelect.value = "user_a";
    roleSelect.dispatchEvent({ type: "change" });
    assert.equal(domEnv.byId.get("assessment-profile-auth").value, "");
    domEnv.byId.get("assessment-profile-auth").value = "Bearer userA-mem-tok";
    domEnv.byId.get("assessment-profile-save").click();

    roleSelect.value = "user_b";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-auth").value = "Bearer userB-mem-tok";
    domEnv.byId.get("assessment-profile-save").click();

    const dumpedSession = JSON.stringify([...domEnv.sessionStore._map.entries()]);
    const dumpedLocal = JSON.stringify([...domEnv.localStore._map.entries()]);
    assert.equal(dumpedSession.includes("admin-mem-tok"), false);
    assert.equal(dumpedSession.includes("userA-mem-tok"), false);
    assert.equal(dumpedLocal.includes("admin-mem-tok"), false);

    // Apply User A to single forms and User A/B to access form
    roleSelect.value = "user_a";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-apply-single").click();
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    domEnv.byId.get("assessment-profile-apply-owner").click();
    assert.equal(domEnv.byId.get("assessment-access-owner-auth").value, "Bearer userA-mem-tok");

    roleSelect.value = "user_b";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-apply-other").click();
    assert.equal(domEnv.byId.get("assessment-access-other-auth").value, "Bearer userB-mem-tok");

    // Conditional hints & non-wipe on validation / 400 / 409 on #assessment-api-form
    domEnv.byId.get("assessment-api-method").value = "PATCH";
    domEnv.byId.get("assessment-api-cookie").value = "sid=temp";
    domEnv.byId.get("assessment-api-headers").value = "X-API-Key: k1\nX-Tenant-ID: t9";
    domEnv.byId.get("assessment-api-json-body").value = '{"filter":{"name":"ok"}}';
    domEnv.byId.get("assessment-api-field").value = "filter.name";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "jwt_none" || cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").dispatchEvent({ type: "change" });
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /очистите поле Cookie/i);
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /PATCH/);

    // 400 error must NOT wipe credentials or body
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-api-message").textContent, /Плохой запрос теста/);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    assert.equal(domEnv.byId.get("assessment-api-cookie").value, "sid=temp");
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, '{"filter":{"name":"ok"}}');
    assert.equal(domEnv.byId.get("assessment-api-headers").value, "X-API-Key: k1\nX-Tenant-ID: t9");

    // 409 error must NOT wipe credentials or body
    runMode = "409";
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-api-message").textContent, /уже выполняется/);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, '{"filter":{"name":"ok"}}');

    // 200 run sends custom_headers + request_method + delay_ms and retains creds until explicit Clear Secrets
    runMode = "200";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();
    const okPayload = apiPayloads.at(-1);
    assert.equal(okPayload.request_method, "PATCH");
    assert.deepEqual(okPayload.custom_headers, { "X-API-Key": "k1", "X-Tenant-ID": "t9" });
    assert.equal(okPayload.delay_ms, 450);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");

    // Explicit "Очистить секреты" clears all credentials & in-memory profiles
    domEnv.byId.get("assessment-clear-secrets").click();
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "");
    assert.equal(domEnv.byId.get("assessment-access-owner-auth").value, "");
    assert.equal(domEnv.byId.get("assessment-access-other-auth").value, "");
    assert.match(domEnv.byId.get("assessment-profiles-status").textContent, /Admin: пусто · User A: пусто · User B: пусто/);

    // MAX_CHECKS displays explicit error on access-form and api-form
    const fullReport = {
      version: 1,
      assets: [{ id: "a-full", name: "https://staging.example.org", scope: "" }],
      findings: [],
      checks: Array.from({ length: MAX_CHECKS }, () => ({
        assetId: "a-full",
        kind: "http",
        at: "2026-12-06T12:00:00.000Z",
        count: 0,
        summary: "",
        outcomes: [],
      })),
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: fullReport, assetId: "a-full" }));
    teardownAssessmentPageForTest();
    initAssessmentPage({ initAuth: false });
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/api/items/1";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    assert.equal(domEnv.byId.get("assessment-access-message").dataset.error, "true");
    assert.match(domEnv.byId.get("assessment-access-message").textContent, new RegExp(`до ${MAX_CHECKS}`));

    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/items";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    assert.equal(domEnv.byId.get("assessment-api-message").dataset.error, "true");
    assert.match(domEnv.byId.get("assessment-api-message").textContent, new RegExp(`до ${MAX_CHECKS}`));
  });

  it("supports #assessment-access-form P1 fields, OpenAPI import autofill, SCOPE.md viewer, and checkedReport > 8 outcomes", async () => {
    // 1. checkedReport allows > 8 outcomes (up to MAX_OUTCOMES) and preserves non-secret metadata
    const bigOutcomes = Object.keys({
      headers: 1,
      cors: 1,
      reflection: 1,
      redirect: 1,
      sql_error: 1,
      header_injection: 1,
      template: 1,
      trace: 1,
      json_exposure: 1,
      graphql_schema: 1,
      jwt_none: 1,
      rate_limit: 1,
    }).map((scenario) => ({ scenario, status: "clear", detail: "OK" }));
    assert.ok(bigOutcomes.length > 8 && bigOutcomes.length <= MAX_OUTCOMES);
    const parsedBig = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.rate-limit-missing",
          severity: "low",
          title: "Missing rate limit",
          evidence: "GET /api/items",
          recommendation: "Add limits",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          target_url: "https://staging.example.org/api/items?token=secret123",
          method: "GET",
          checks: ["rate_limit"],
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "many checks",
          outcomes: bigOutcomes,
        },
      ],
    });
    assert.equal(parsedBig.checks[0].outcomes.length, 12);
    assert.equal(parsedBig.findings[0].target_url, "https://staging.example.org/api/items?token=%5BREDACTED%5D");

    const seenCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      seenCalls.push({ url, method: init.method || "GET", headers: init.headers, body: init.body ? JSON.parse(init.body) : null });
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-oa" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      if (url === "/api/scope") {
        return new Response(
          JSON.stringify({
            content: [
              "# Scope",
              "## Разрешённые цели",
              "- https://staging.example.org/api",
              "## Разрешённые изменения",
              "- https://staging.example.org/api/orders/101",
              "## Разрешённые локальные адреса",
              "- 127.0.0.1",
            ].join("\n"),
            dirty_since_session: true,
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/openapi-parse") {
        return new Response(
          JSON.stringify({
            format: "openapi3",
            spec_version: "3.0.1",
            title: "Orders API",
            api_version: "1.0",
            endpoints: [
              {
                path: "/api/orders/101",
                method: "PUT",
                url: "https://staging.example.org/api/orders/101",
                summary: "Update order",
                requires_auth: true,
                deprecated: false,
                query_params: ["expand"],
                sample_query: "expand=items",
                request_content_type: "application/json",
                sample_body: { status: "shipped", note: "ok" },
                request_fields: ["status", "note"],
              },
            ],
            warnings: [],
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/run") {
        return new Response(
          JSON.stringify({
            requests: 3,
            results: [{ scenario: "access", status: "finding", detail: "HTTP 200" }],
            findings: [
              {
                rule: "active.access-comparison",
                severity: "medium",
                title: "Cross-ID BOLA",
                evidence: "PUT /api/orders/101",
                recommendation: "Check ownership",
              },
            ],
            comparison: [
              { role: "owner", status: 200, bytes: 42 },
              { role: "other", status: 200, bytes: 42 },
              { role: "unauth", status: 401, bytes: 12 },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // SCOPE.md collapsible viewer
    const scopeViewer = domEnv.byId.get("assessment-scope-viewer");
    scopeViewer.open = true;
    scopeViewer.dispatchEvent({ type: "toggle" });
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /https:\/\/staging\.example\.org\/api/);
    assert.match(domEnv.byId.get("assessment-scope-mutations").textContent, /https:\/\/staging\.example\.org\/api\/orders\/101/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, false);
    assert.match(domEnv.byId.get("assessment-scope-private").textContent, /127\.0\.0\.1/);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, false);
    assert.equal(domEnv.byId.get("assessment-scope-dirty-hint").hidden, false);

    // OpenAPI import & autofill into API, Active, and Access forms
    domEnv.byId.get("assessment-openapi-spec").value = '{"openapi":"3.0.1"}';
    domEnv.byId.get("assessment-openapi-base-url").value = "https://staging.example.org";
    domEnv.byId.get("assessment-openapi-parse").click();
    await flushMicrotasks();

    assert.equal(domEnv.byId.get("assessment-openapi-results").hidden, false);
    assert.match(domEnv.byId.get("assessment-openapi-endpoint-info").textContent, /Update order/);

    domEnv.byId.get("assessment-openapi-fill-api").click();
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/api/orders/101");
    assert.equal(domEnv.byId.get("assessment-api-method").value, "PUT");
    assert.match(domEnv.byId.get("assessment-api-json-body").value, /"status": "shipped"/);
    assert.equal(domEnv.byId.get("assessment-api-field").value, "status");
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /может изменить состояние цели/);
    assert.equal(
      domEnv.byId.get("assessment-api-hints").textContent.includes("Разрешённые изменения"),
      false
    );

    domEnv.byId.get("assessment-openapi-fill-active").click();
    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/api/orders/101?expand=items");
    assert.equal(domEnv.byId.get("assessment-active-method").value, "PUT:json");

    domEnv.byId.get("assessment-openapi-fill-access").click();
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/api/orders/101");
    assert.equal(domEnv.byId.get("assessment-access-method").value, "PUT");
    assert.match(domEnv.byId.get("assessment-access-body").value, /"status": "shipped"/);

    // Submit #assessment-access-form with P1 fields (other_url, include_unauth, request_method, body)
    domEnv.byId.get("assessment-access-other-url").value = "https://staging.example.org/api/orders/102";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer tok-owner";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer tok-other";
    domEnv.byId.get("assessment-access-include-unauth").checked = true;
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await flushMicrotasks();

    const runCall = seenCalls.find((c) => c.url === "/api/assessment/run");
    assert.ok(runCall);
    assert.equal(runCall.body.mode, "access");
    assert.equal(runCall.body.access_kind, "object");
    assert.equal(runCall.body.request_method, "PUT");
    assert.equal(runCall.body.other_url, "https://staging.example.org/api/orders/102");
    assert.equal(runCall.body.include_unauth, true);
    assert.equal(runCall.body.parameter_location, "json");
    assert.match(domEnv.byId.get("assessment-access-results").textContent, /owner HTTP 200 \(42 Б\)/);
  });

  it("deduplicates findings by endpoint/method without storing secrets and supports api.* & access retests", async () => {
    const runHistory = [];
    let nextResponseQueue = [
      // 1. GET /api/users -> rate-limit finding
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 2. POST /api/users -> same rule/title/evidence, different method -> MUST NOT collapse!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 3. GET /api/orders -> same rule/title/evidence/method, different URL -> MUST NOT collapse!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 4. Retest finding #1 (GET /api/users) -> clear -> verified!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "clear", detail: "OK" }],
        findings: [],
      },
      // 5. Access comparison function finding (BFLA)
      {
        requests: 2,
        results: [{ scenario: "access", status: "finding", detail: "HTTP 200/200" }],
        findings: [
          {
            rule: "active.function-access",
            severity: "medium",
            title: "BFLA on admin export",
            evidence: "POST /api/admin/export",
            recommendation: "Check role",
          },
        ],
      },
      // 6. Retest BFLA finding -> clear -> verified!
      {
        requests: 2,
        results: [{ scenario: "access", status: "clear", detail: "HTTP 200/403" }],
        findings: [],
      },
    ];

    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-dedup" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      runHistory.push(JSON.parse(init.body));
      return new Response(JSON.stringify(nextResponseQueue.shift()), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const apiForm = domEnv.byId.get("assessment-api-form");
    for (const cb of apiForm.querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-authorization").value = "Bearer ultra-secret-tok";

    // Run 1: GET /api/users
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/users";
    domEnv.byId.get("assessment-api-method").value = "GET";
    apiForm.requestSubmit();
    await flushMicrotasks();

    // Run 2: POST /api/users
    domEnv.byId.get("assessment-api-method").value = "POST";
    apiForm.requestSubmit();
    await flushMicrotasks();

    // Run 3: GET /api/orders
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/orders";
    domEnv.byId.get("assessment-api-method").value = "GET";
    apiForm.requestSubmit();
    await flushMicrotasks();

    const savedMid = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedMid.report.findings.length, 3);
    // Stored metadata must never contain secrets
    const serializedFindings = JSON.stringify(savedMid.report.findings);
    assert.equal(serializedFindings.includes("ultra-secret-tok"), false);
    assert.equal(savedMid.report.findings[0].target_url, "https://staging.example.org/api/users");
    assert.equal(savedMid.report.findings[0].method, "GET");
    assert.equal(savedMid.report.findings[1].method, "POST");
    assert.equal(savedMid.report.findings[2].target_url, "https://staging.example.org/api/orders");

    // Retest finding #1 (GET /api/users) while form currently holds GET /api/orders -> restores /api/users & GET!
    const retestBtns = domEnv.byId.get("assessment-findings").querySelectorAll(".assessment-retest-btn");
    assert.equal(retestBtns.length, 3);
    retestBtns[0].click();
    await flushMicrotasks();

    assert.equal(runHistory[3].url, "https://staging.example.org/api/users");
    assert.equal(runHistory[3].request_method, "GET");
    assert.equal(runHistory[3].authorization, "Bearer ultra-secret-tok");
    const savedAfterApiRetest = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedAfterApiRetest.report.findings[0].status, "verified");
    assert.equal(savedAfterApiRetest.report.findings[1].status, "open");

    // Access comparison (function / BFLA) finding -> retest targets #assessment-access-form and verifies!
    domEnv.byId.get("assessment-access-kind").value = "function";
    domEnv.byId.get("assessment-access-method").value = "POST";
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/api/admin/export";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer admin-tok";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer user-tok";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await flushMicrotasks();

    // Change access-url/kind away, then click retest on active.function-access finding (sorted first because medium > low)
    domEnv.byId.get("assessment-access-kind").value = "object";
    domEnv.byId.get("assessment-access-method").value = "GET";
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/other";
    const allRetests = domEnv.byId.get("assessment-findings").querySelectorAll(".assessment-retest-btn");
    allRetests[0].click();
    await flushMicrotasks();

    assert.equal(runHistory[5].mode, "access");
    assert.equal(runHistory[5].access_kind, "function");
    assert.equal(runHistory[5].request_method, "POST");
    assert.equal(runHistory[5].url, "https://staging.example.org/api/admin/export");
    const savedFinal = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    const bflaFinding = savedFinal.report.findings.find((f) => f.rule === "active.function-access");
    assert.equal(bflaFinding?.status, "verified");

    // Helper unit assertions for custom headers & scope parsing
    assert.deepEqual(parseCustomHeadersInput("X-API-Key: abc\nX-Tenant-ID: t1"), {
      "X-API-Key": "abc",
      "X-Tenant-ID": "t1",
    });
    assert.throws(() => parseCustomHeadersInput("Host: evil.invalid"), /запрещён/);
    assert.deepEqual(
      parseScopeSections("## Разрешённые цели\n- https://a.test\n## Разрешённые изменения\n- https://a.test/post"),
      { targets: ["https://a.test"], mutations: ["https://a.test/post"], privateIps: [] }
    );
    assert.notEqual(
      buildFindingDedupKey({ source: "active", rule: "r", title: "t", evidence: "e", method: "GET", target_url: "https://a.test/1" }),
      buildFindingDedupKey({ source: "active", rule: "r", title: "t", evidence: "e", method: "POST", target_url: "https://a.test/1" })
    );
    const customAccess = buildAccessPayload({
      accessKind: "object",
      requestMethod: "PATCH",
      url: "https://a.test/1",
      otherUrl: "https://a.test/2",
      body: '{"x":1}',
      includeUnauth: true,
    });
    assert.equal(customAccess.parameter_location, "json");
    assert.equal(customAccess.other_url, "https://a.test/2");
    const customApi = buildApiPayload({
      url: "https://a.test/items",
      requestMethod: "PUT",
      checks: ["openapi_inventory"],
      openapiSpec: '{"openapi":"3.0.0"}',
      customHeaders: '{"X-API-Key":"v"}',
    });
    assert.equal(customApi.request_method, "PUT");
    assert.deepEqual(customApi.custom_headers, { "X-API-Key": "v" });
    assert.equal(customApi.openapi_spec, '{"openapi":"3.0.0"}');
  });

  it("loads /api/assessment/catalog dynamically and merges new API checks/rules cleanly", async () => {
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-cat" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") {
        return new Response(
          JSON.stringify({
            version: 2,
            api: {
              checks: ["rate_limit", "custom_future_probe"],
              labels: { custom_future_probe: "Будущая проверка" },
              rules: { custom_future_probe: ["api.custom-future"] },
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    assert.equal(getRetestScenario("api.custom-future"), "custom_future_probe");
    const checkboxes = domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]');
    assert.ok(checkboxes.some((cb) => cb.value === "custom_future_probe"));
  });

  it("updates open SCOPE.md viewer cleanly on controller-wrapped SSE scope events", async () => {
    const encoder = new TextEncoder();
    const sseScopeEvent = {
      state_seq: 9,
      scope: {
        content: [
          "## Разрешённые цели",
          "- https://live-sse.example.org/api",
          "## Разрешённые изменения",
          "- https://live-sse.example.org/api/items",
        ].join("\n"),
        dirty_since_session: true,
      },
    };
    const sseBody = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode(`event: scope\ndata: ${JSON.stringify(sseScopeEvent)}\n\n`));
        controller.close();
      },
    });
    globalThis.fetch = async (url) => {
      if (url === "/api/events") {
        return new Response(sseBody, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      if (url === "/api/scope") {
        return new Response(JSON.stringify({ content: "", dirty_since_session: false }), { status: 200 });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-scope" }), { status: 200 });
    };

    const scopeViewer = domEnv.byId.get("assessment-scope-viewer");
    scopeViewer.open = true;
    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /https:\/\/live-sse\.example\.org\/api/);
    assert.match(domEnv.byId.get("assessment-scope-mutations").textContent, /https:\/\/live-sse\.example\.org\/api\/items/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, false);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, true);
    assert.equal(domEnv.byId.get("assessment-scope-dirty-hint").hidden, false);

    domEnv.byId.get("assessment-scope-refresh").click();
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /Не ограничено/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, true);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, true);
  });

  it("preserves and renders non-error detail, diagnostics, comparison, and OWASP/CWE across asset switches & checkedReport", async () => {
    // 1. checkedReport preserves diagnostics (including status: null), comparison, spec_summary, method, owasp_api, cwe
    // and strips unexpected keys / redacts query secrets in path
    const reportObj = {
      version: 1,
      assets: [
        { id: "a1", name: "https://staging.example.org", scope: "" },
        { id: "a2", name: "https://other.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          title: "BOPLA",
          evidence: "POST /api/users",
          recommendation: "Allowlist",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "POST",
          target_url: "https://staging.example.org/api/users",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          method: "POST",
          summary: "https://staging.example.org/api/users; запросов: 2",
          spec_summary: { title: "Users API", api_version: "1.2", endpoint_count: 5 },
          comparison: [
            { role: "owner", method: "GET", url: "https://staging.example.org/api/orders/1", status: 200, bytes: 80, sha256: "abc123def456" },
          ],
          outcomes: [
            {
              scenario: "headers",
              status: "clear",
              detail: "Все обязательные заголовки присутствуют",
              diagnostics: {
                method: "GET",
                path: "/api/users?token=leak123",
                status: 200,
                content_type: "application/json",
                bytes: 80,
                duration_ms: 9,
                owasp_api: "API8:2023",
                cwe: "CWE-693",
                secret_leak: "should-be-stripped",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 80,
                  probe_status: 200,
                  probe_bytes: 112,
                  added_keys: ["role"],
                  removed_keys: [],
                  changed_keys: ["updated_at"],
                },
              },
            },
            {
              scenario: "reflection",
              status: "error",
              detail: "Таймаут соединения",
              diagnostics: {
                method: "GET",
                path: "/search",
                status: null,
                content_type: "",
                bytes: 0,
                duration_ms: 5000,
                owasp_api: "API8:2023",
                cwe: "CWE-79",
              },
            },
          ],
        },
      ],
    };
    const validated = checkedReport(reportObj);
    assert.equal(validated.findings[0].owasp_api, "API3:2023");
    assert.equal(validated.findings[0].cwe, "CWE-915");
    assert.equal(validated.checks[0].method, "POST");
    assert.equal(validated.checks[0].spec_summary.title, "Users API");
    assert.equal(validated.checks[0].comparison[0].sha256, "abc123def456");
    assert.equal(validated.checks[0].outcomes[0].diagnostics.path, "/api/users?token=%5BREDACTED%5D");
    assert.equal(validated.checks[0].outcomes[0].diagnostics.secret_leak, undefined);
    assert.deepEqual(validated.checks[0].outcomes[0].diagnostics.baseline_vs_probe.added_keys, ["role"]);
    assert.equal(validated.checks[0].outcomes[1].diagnostics.status, null);

    // 2. normalizeChatAssessmentEvent preserves diagnostics, comparison, spec_summary, method, owasp_api, cwe
    const normChat = normalizeChatAssessmentEvent({
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/users",
      method: "POST",
      requests: 2,
      results: [
        {
          scenario: "mass_assignment",
          status: "finding",
          detail: "Добавлено поле role",
          diagnostics: {
            method: "POST",
            path: "/api/users",
            status: 200,
            content_type: "application/json",
            bytes: 128,
            duration_ms: 11,
            owasp_api: "API3:2023",
            cwe: "CWE-915",
            baseline_vs_probe: {
              baseline_status: 200,
              baseline_bytes: 96,
              probe_status: 200,
              probe_bytes: 128,
              added_keys: ["role"],
              removed_keys: [],
              changed_keys: [],
            },
          },
        },
      ],
      findings: [
        {
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA",
          evidence: "role accepted",
          recommendation: "Allowlist",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
        },
      ],
      comparison: reportObj.checks[0].comparison,
      spec_summary: reportObj.checks[0].spec_summary,
      timestamp: "2026-12-06T12:00:00.000Z",
    });
    assert.equal(normChat.method, "POST");
    assert.equal(normChat.outcomes[0].diagnostics.owasp_api, "API3:2023");
    assert.equal(normChat.findings[0].cwe, "CWE-915");
    assert.equal(normChat.comparison.length, 1);
    assert.equal(normChat.spec_summary.endpoint_count, 5);

    // 2b. normalizeChatAssessmentEvent forwards full retest metadata (mode, parameter, parameter_location, field, other_url, include_unauth)
    const chatRetestNorm = normalizeChatAssessmentEvent({
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/orders/1?api_key=leak-chat-1",
      parameter: "order.status",
      parameter_location: "json",
      field: "role",
      access_kind: "object",
      other_url: "https://staging.example.org/api/orders/2?token=leak-chat-2",
      include_unauth: true,
      checks: ["mass_assignment"],
      requests: 3,
      results: [{ scenario: "mass_assignment", status: "finding", detail: "Accepted extra field" }],
      findings: [
        {
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA from chat",
          evidence: "role field modified",
          recommendation: "Enforce allowlist",
        },
      ],
      timestamp: "2026-12-06T12:05:00.000Z",
    });
    assert.equal(chatRetestNorm.findings.length, 1);
    assert.equal(chatRetestNorm.findings[0].method, "POST");
    assert.equal(chatRetestNorm.findings[0].parameter, "order.status");
    assert.equal(chatRetestNorm.findings[0].parameter_location, "json");
    assert.equal(chatRetestNorm.findings[0].field, "role");
    assert.equal(chatRetestNorm.findings[0].access_kind, "object");
    assert.equal(
      chatRetestNorm.findings[0].other_url,
      "https://staging.example.org/api/orders/2?token=%5BREDACTED%5D"
    );
    assert.equal(chatRetestNorm.findings[0].include_unauth, true);
    assert.deepEqual(chatRetestNorm.findings[0].checks, ["mass_assignment"]);

    // 3. UI renders clear/finding detail + diagnostics + comparison in active/history panels and preserves across asset switches
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-p2" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      return new Response(
        JSON.stringify({
          requests: 2,
          method: "POST",
          results: [
            {
              scenario: "headers",
              status: "clear",
              detail: "Заголовки в порядке (clear detail)",
              diagnostics: {
                method: "GET",
                path: "/api/items",
                status: 200,
                content_type: "application/json",
                bytes: 64,
                duration_ms: 5,
                owasp_api: "API8:2023",
                cwe: "CWE-693",
              },
            },
            {
              scenario: "reflection",
              status: "finding",
              detail: "Маркер отражён (finding detail)",
              diagnostics: {
                method: "POST",
                path: "/api/items",
                status: 200,
                content_type: "text/html",
                bytes: 256,
                duration_ms: 14,
                owasp_api: "API8:2023",
                cwe: "CWE-79",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 210,
                  probe_status: 200,
                  probe_bytes: 256,
                  added_keys: ["debug_html"],
                  removed_keys: [],
                  changed_keys: [],
                },
              },
            },
          ],
          findings: [
            {
              rule: "active.reflection",
              severity: "medium",
              title: "XSS reflection",
              evidence: "POST /api/items",
              recommendation: "Escape HTML",
              owasp_api: "API8:2023",
              cwe: "CWE-79",
            },
          ],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    domEnv.byId.get("assessment-asset-name").value = "https://other.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Switch back to first asset and run active check
    const assetSelect = domEnv.byId.get("assessment-asset");
    const firstAssetId = assetSelect.children[0].value;
    const secondAssetId = assetSelect.children[1].value;
    assetSelect.value = firstAssetId;
    assetSelect.dispatchEvent(new Event("change"));

    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/api/items";
    domEnv.byId.get("assessment-active-parameter").value = "q";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "headers" || cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await flushMicrotasks();

    const activeResultsText = domEnv.byId.get("assessment-active-results").textContent;
    assert.match(activeResultsText, /Заголовки в порядке \(clear detail\)/);
    assert.match(activeResultsText, /Маркер отражён \(finding detail\)/);
    assert.match(activeResultsText, /debug_html/);
    assert.match(activeResultsText, /API8:2023/);
    assert.match(activeResultsText, /CWE-79/);

    // History displays detail for ALL statuses (clear AND finding!)
    const historyBeforeSwitch = domEnv.byId.get("assessment-history").textContent;
    assert.match(historyBeforeSwitch, /без срабатываний · Заголовки в порядке \(clear detail\)/);
    assert.match(historyBeforeSwitch, /находка · Маркер отражён \(finding detail\)/);
    assert.match(historyBeforeSwitch, /debug_html/);

    // Switch to asset 2 then back to asset 1 -> history details and diagnostics MUST survive!
    assetSelect.value = secondAssetId;
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(domEnv.byId.get("assessment-history").children.length, 0);

    assetSelect.value = firstAssetId;
    assetSelect.dispatchEvent(new Event("change"));
    const historyAfterSwitch = domEnv.byId.get("assessment-history").textContent;
    assert.match(historyAfterSwitch, /Заголовки в порядке \(clear detail\)/);
    assert.match(historyAfterSwitch, /Маркер отражён \(finding detail\)/);
    assert.match(historyAfterSwitch, /debug_html/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /API8:2023/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /CWE-79/);
  });

  it("filters findings by OWASP API, source, status, and severity and resets filters on asset switch", async () => {
    const seededReport = {
      version: 1,
      assets: [
        { id: "a1", name: "https://api.example.org", scope: "" },
        { id: "a2", name: "https://second.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "active.access-comparison",
          severity: "high",
          title: "BOLA Finding",
          evidence: "GET /orders/1",
          recommendation: "Check authz",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          owasp_api: "API1:2023",
          cwe: "CWE-639",
        },
        {
          id: "f2",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA Finding",
          evidence: "PATCH /users",
          recommendation: "Allowlist",
          status: "verified",
          updatedAt: "2026-12-06T12:01:00.000Z",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
        },
        {
          id: "f3",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          title: "Manual Finding",
          evidence: "Manual review",
          recommendation: "Review",
          status: "fixed",
          updatedAt: "2026-12-06T12:02:00.000Z",
        },
      ],
      checks: [],
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));
    initAssessmentPage({ initAuth: false });

    const findingsList = domEnv.byId.get("assessment-findings");
    const owaspEl = domEnv.byId.get("assessment-owasp-filter");
    const sourceEl = domEnv.byId.get("assessment-source-filter");
    const statusEl = domEnv.byId.get("assessment-status-filter");
    const severityEl = domEnv.byId.get("assessment-severity-filter");

    assert.equal(findingsList.children.length, 3);
    const owaspOpts = owaspEl.children.map((o) => o.value);
    assert.deepEqual(owaspOpts, ["all", "API1:2023", "API3:2023"]);

    // Filter by OWASP API
    owaspEl.value = "API1:2023";
    owaspEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /BOLA Finding/);

    // Reset OWASP, filter by source === 'manual'
    owaspEl.value = "all";
    owaspEl.dispatchEvent(new Event("change"));
    sourceEl.value = "manual";
    sourceEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /Manual Finding/);

    // Reset source, filter by status === 'verified'
    sourceEl.value = "all";
    sourceEl.dispatchEvent(new Event("change"));
    statusEl.value = "verified";
    statusEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /BOPLA Finding/);

    // Combine conflicting severity filter -> empty message
    severityEl.value = "critical";
    severityEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 0);
    assert.equal(domEnv.byId.get("assessment-findings-empty").hidden, false);
    assert.match(domEnv.byId.get("assessment-findings-empty").textContent, /По выбранным фильтрам находок нет/);

    // Switch asset -> resets all filters back to "all"
    const assetSelect = domEnv.byId.get("assessment-asset");
    assetSelect.value = "a2";
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(severityEl.value, "all");
    assert.equal(owaspEl.value, "all");
    assert.equal(sourceEl.value, "all");
    assert.equal(statusEl.value, "all");
  });

  it("renders diagnostics/comparison/spec_summary in access & api panels, preserves across JSON round-trip, and rejects malformed P2 metadata", async () => {
    // Reject malformed P2 fields in checkedReport
    const baseValid = {
      version: 1,
      assets: [{ id: "a1", name: "https://api.example.org", scope: "" }],
      findings: [],
      checks: [],
    };
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          findings: [
            {
              id: "f1",
              assetId: "a1",
              source: "active",
              rule: "api.jwt-none",
              severity: "high",
              title: "JWT",
              evidence: "ev",
              recommendation: "",
              status: "open",
              updatedAt: "2026-12-06T12:00:00.000Z",
              owasp_api: { bad: true },
            },
          ],
        }),
      /версии 1/
    );
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "ok",
              outcomes: [{ scenario: "headers", status: "clear", detail: "ok", diagnostics: "bad" }],
            },
          ],
        }),
      /версии 1/
    );
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "ok",
              outcomes: [],
              comparison: ["bad-entry"],
            },
          ],
        }),
      /версии 1/
    );

    let step = 0;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-panels" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      step += 1;
      if (step === 1) {
        // Access comparison run
        return new Response(
          JSON.stringify({
            requests: 2,
            method: "GET",
            comparison: [
              { role: "owner", method: "GET", url: "https://api.example.org/orders/1", status: 200, bytes: 77, sha256: "1122334455667788" },
              { role: "other", method: "GET", url: "https://api.example.org/orders/1", status: 403, bytes: 19, sha256: "8877665544332211" },
            ],
            results: [
              {
                scenario: "access",
                status: "clear",
                detail: "Доступ ограничен (403)",
                diagnostics: {
                  method: "GET",
                  path: "/orders/1",
                  status: 403,
                  content_type: "application/json",
                  bytes: 19,
                  duration_ms: 8,
                  owasp_api: "API1:2023",
                  cwe: "CWE-639",
                  baseline_vs_probe: {
                    baseline_status: 200,
                    baseline_bytes: 77,
                    probe_status: 403,
                    probe_bytes: 19,
                    added_keys: [],
                    removed_keys: ["total"],
                    changed_keys: [],
                  },
                },
              },
            ],
            findings: [],
          }),
          { status: 200 }
        );
      }
      // API run
      return new Response(
        JSON.stringify({
          requests: 2,
          method: "GET",
          spec_summary: { format: "openapi3", spec_version: "3.0.0", title: "Inventory API", api_version: "1.0", endpoint_count: 3 },
          results: [
            {
              scenario: "openapi_inventory",
              status: "finding",
              detail: "Найдены недокументированные поля",
              diagnostics: {
                method: "GET",
                path: "/openapi.json",
                status: 200,
                content_type: "application/json",
                bytes: 512,
                duration_ms: 15,
                owasp_api: "API9:2023",
                cwe: "CWE-1059",
              },
            },
          ],
          findings: [
            {
              rule: "api.openapi-drift",
              severity: "low",
              title: "OpenAPI drift",
              evidence: "GET /openapi.json",
              recommendation: "Update spec",
              owasp_api: "API9:2023",
              cwe: "CWE-1059",
            },
          ],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    domEnv.byId.get("assessment-asset-name").value = "https://api.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Submit access comparison form
    domEnv.byId.get("assessment-access-url").value = "https://api.example.org/orders/1";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer tok1";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer tok2";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await flushMicrotasks();

    const accessResultsText = domEnv.byId.get("assessment-access-results").textContent;
    assert.match(accessResultsText, /Доступ ограничен \(403\)/);
    assert.match(accessResultsText, /API1:2023/);
    assert.match(accessResultsText, /CWE-639/);
    assert.match(accessResultsText, /112233445566/);
    assert.match(accessResultsText, /total/);

    // Submit API form
    domEnv.byId.get("assessment-api-url").value = "https://api.example.org/items";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "openapi_inventory";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();

    const apiResultsText = domEnv.byId.get("assessment-api-results").textContent;
    assert.match(apiResultsText, /Найдены недокументированные поля/);
    assert.match(apiResultsText, /Inventory API v1\.0 · endpoints: 3/);
    assert.match(apiResultsText, /API9:2023/);
    assert.match(apiResultsText, /CWE-1059/);

    // JSON export/import round-trip preserves everything via checkedReport
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    const reimported = checkedReport(JSON.parse(JSON.stringify(saved.report)));
    assert.equal(reimported.checks.length, 2);
    assert.equal(reimported.checks[0].comparison[0].sha256, "1122334455667788");
    assert.deepEqual(reimported.checks[0].outcomes[0].diagnostics.baseline_vs_probe.removed_keys, ["total"]);
    assert.equal(reimported.checks[1].spec_summary.title, "Inventory API");
    assert.equal(reimported.findings[0].owasp_api, "API9:2023");
    assert.equal(reimported.findings[0].cwe, "CWE-1059");

    // SARIF round-trip preserves OWASP/CWE tags
    const sarifRoundTrip = sarifFindings(toSarif(reimported));
    assert.equal(sarifRoundTrip[0].owasp_api, "API9:2023");
    assert.equal(sarifRoundTrip[0].cwe, "CWE-1059");
  });

  it("handles non-array HTMLCollection in prepareRetestForm, valid HTML5 delay step, disallowed headers, secret query params, and prototype safety", () => {
    // 1. HTMLCollection / HTMLOptionsCollection (Array.isArray === false) in prepareRetestForm
    const urlEl = { value: "", checkValidity: () => true };
    const parameterEl = { value: "" };
    let dispatchedChange = 0;
    const optionItems = [
      { value: "GET:query" },
      { value: "POST:form" },
      { value: "POST:json" },
      { value: "PUT:form" },
    ];
    const htmlCollectionLike = {
      length: optionItems.length,
      0: optionItems[0],
      1: optionItems[1],
      2: optionItems[2],
      3: optionItems[3],
    };
    assert.equal(Array.isArray(htmlCollectionLike), false);
    const methodEl = {
      value: "GET:query",
      children: htmlCollectionLike,
      dispatchEvent(ev) {
        if (ev?.type === "change") dispatchedChange += 1;
      },
    };
    const formEl = {
      querySelectorAll: () => [{ value: "reflection", checked: false, disabled: false }],
    };
    const prep = prepareRetestForm({
      finding: {
        source: "active",
        rule: "active.reflection",
        target_url: "https://staging.example.org/search",
        method: "POST",
        parameter: "q",
        parameter_location: "json",
      },
      urlEl,
      methodEl,
      parameterEl,
      formEl,
    });
    assert.equal(prep.ok, true);
    assert.equal(methodEl.value, "POST:json");
    assert.equal(parameterEl.value, "q");
    assert.equal(dispatchedChange, 1);

    // Also verify .options collection preference over .children when both are array-like
    const methodWithOptions = {
      value: "GET:query",
      options: {
        length: 2,
        0: { value: "GET:query" },
        1: { value: "PUT:form" },
        [Symbol.iterator]: function* () {
          yield this[0];
          yield this[1];
        },
      },
      children: { length: 0 },
      dispatchEvent() {},
    };
    const prepPut = prepareRetestForm({
      finding: {
        source: "active",
        rule: "active.sql-error",
        target_url: "https://staging.example.org/items",
        method: "PUT",
        parameter: "name",
        parameter_location: "form",
      },
      urlEl: { value: "", checkValidity: () => true },
      methodEl: methodWithOptions,
      parameterEl: { value: "" },
      formEl: { querySelectorAll: () => [{ value: "sql_error", checked: false, disabled: false }] },
    });
    assert.equal(prepPut.ok, true);
    assert.equal(methodWithOptions.value, "PUT:form");

    // 2. HTML5 delay step validation in web/assessment.html matches default value=250
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const assessmentHtml = fs.readFileSync(path.join(repoRoot, "web", "assessment.html"), "utf8");
    for (const delayId of ["assessment-active-delay", "assessment-access-delay", "assessment-api-delay"]) {
      const m = assessmentHtml.match(new RegExp(`<input[^>]*id="${delayId}"[^>]*>`));
      assert.ok(m, `Missing #${delayId}`);
      const minAttr = Number(m[0].match(/min="(\d+)"/)?.[1]);
      const maxAttr = Number(m[0].match(/max="(\d+)"/)?.[1]);
      const stepAttr = Number(m[0].match(/step="(\d+)"/)?.[1]);
      const valAttr = Number(m[0].match(/value="(\d+)"/)?.[1]);
      assert.equal(valAttr, 250);
      assert.equal((valAttr - minAttr) % stepAttr, 0);
      assert.equal(parseQueueDelayMs(String(valAttr)), 250);
      assert.ok(valAttr >= minAttr && valAttr <= maxAttr);
    }

    // 3. Disallowed custom headers parity (all 31 server-blocked headers + x-qwen-* prefix)
    assert.equal(DISALLOWED_CUSTOM_HEADERS.size, 31);
    for (const hdr of [
      "Authorization",
      "Trailers",
      "Cookie",
      "Set-Cookie",
      "Content-Type",
      "Host",
      "X-Forwarded-Host",
      "X-Forwarded-For",
      "X-Forwarded-Proto",
      "Forwarded",
      "X-HTTP-Method-Override",
      "X-Method-Override",
      "X-Original-Url",
      "X-Rewrite-Url",
      "Proxy-Authorization",
      "Proxy-Authenticate",
      "Proxy-Host",
      "Proxy-Custom-Forward",
      "X-Qwen-Token",
      "X-Qwen-Csrf",
      "X-Qwen-Assessment-Token",
      "X-Qwen-Internal",
    ]) {
      assert.throws(() => parseCustomHeadersInput(`${hdr}: bad-value`), /запрещён/);
      assert.throws(() => parseCustomHeadersInput({ [hdr]: "bad-value" }), /запрещён/);
    }

    // 4. Prototype keys rejected in parseCustomHeadersInput and applyAssessmentCatalog
    for (const badPayload of [
      '{"__proto__":"evil"}',
      '{"constructor":"evil"}',
      '{"prototype":"evil"}',
      "constructor: evil",
      "prototype: evil",
    ]) {
      assert.throws(() => parseCustomHeadersInput(badPayload));
    }
    assert.equal(({}).evil, undefined);

    const prevApiLen = API_CHECKS.length;
    applyAssessmentCatalog({
      http: { scenarios: ["__proto__", "constructor", "prototype"] },
      api: {
        checks: ["__proto__", "constructor"],
        labels: { __proto__: "bad", constructor: "bad" },
        rules: {
          rate_limit: ["__proto__", "constructor", "prototype"],
          __proto__: ["api.evil"],
        },
      },
      labels: { __proto__: "bad", constructor: "bad" },
      retest_rules: { __proto__: "headers", constructor: "headers", prototype: "headers" },
    });
    assert.equal(API_CHECKS.length, prevApiLen);
    assert.equal(Object.hasOwn(ACTIVE_SCENARIOS, "__proto__"), false);
    assert.equal(Object.hasOwn(ACTIVE_SCENARIOS, "constructor"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "__proto__"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "constructor"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "prototype"), false);

    // 5. SECRET_QUERY_KEY_RE redacts hyphenated & short session params without over-redacting benign params
    const maskedUrl = sanitizeNonSecretUrl(
      "https://api.example.org/items?api-key=k1&x-api-key=k2&access-token=t1&auth-token=t2&client-secret=s1&session-id=sid1&sid=s2&jsessionid=j1&page=3&user_id=9"
    );
    assert.match(maskedUrl, /api-key=%5BREDACTED%5D/);
    assert.match(maskedUrl, /x-api-key=%5BREDACTED%5D/);
    assert.match(maskedUrl, /access-token=%5BREDACTED%5D/);
    assert.match(maskedUrl, /auth-token=%5BREDACTED%5D/);
    assert.match(maskedUrl, /client-secret=%5BREDACTED%5D/);
    assert.match(maskedUrl, /session-id=%5BREDACTED%5D/);
    assert.match(maskedUrl, /sid=%5BREDACTED%5D/);
    assert.match(maskedUrl, /jsessionid=%5BREDACTED%5D/);
    assert.match(maskedUrl, /page=3/);
    assert.match(maskedUrl, /user_id=9/);
    assert.equal(
      sanitizeNonSecretPath("/callback?x-api-key=secret123&sid=abc&view=full"),
      "/callback?x-api-key=%5BREDACTED%5D&sid=%5BREDACTED%5D&view=full"
    );
  });

  it("P1 single-run cancel buttons abort fetch and wait for cancelAssessment before unlocking, and cancelAssessment/parseOpenApiSpecRequest retry stale CSRF on 403", async () => {
    initAuthToken();
    // Seed cached CSRF token so cancelAssessment hits a stale-CSRF 403 on first POST
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ csrf_token: "csrf-stale-0" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    await apiGet("/api/state");

    // 1. Stale CSRF 403 retry in cancelAssessment and parseOpenApiSpecRequest
    let cancelAttempts = 0;
    let stateRefreshes = 0;
    const cancelRes = await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        if (url === "/api/state") {
          stateRefreshes += 1;
          return new Response(JSON.stringify({ csrf_token: `csrf-refreshed-${stateRefreshes}` }), { status: 200 });
        }
        cancelAttempts += 1;
        if (cancelAttempts === 1) {
          assert.equal(init.headers["X-Qwen-CSRF"], "csrf-stale-0");
          return new Response(JSON.stringify({ error: "Invalid CSRF" }), { status: 403 });
        }
        assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-1");
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      },
    });
    assert.deepEqual(cancelRes, { ok: true, cancelling: true });
    assert.equal(cancelAttempts, 2);

    let parseAttempts = 0;
    const parsedSpec = await parseOpenApiSpecRequest(
      { spec_text: '{"openapi":"3.0.1"}' },
      {
        fetchImpl: async (url, init = {}) => {
          if (url === "/api/state") {
            stateRefreshes += 1;
            return new Response(JSON.stringify({ csrf_token: `csrf-refreshed-${stateRefreshes}` }), { status: 200 });
          }
          parseAttempts += 1;
          if (parseAttempts === 1) {
            assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-1");
            return new Response(JSON.stringify({ error: "Stale CSRF" }), { status: 403 });
          }
          assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-2");
          return new Response(JSON.stringify({ ok: true, endpoints: [], spec_summary: {} }), { status: 200 });
        },
      }
    );
    assert.equal(parsedSpec.ok, true);
    assert.equal(parseAttempts, 2);

    // 2. Single-run cancel buttons (active, access, api) and queue cancel wait for /api/assessment/cancel
    let activeRunSignal = null;
    let releaseCancelGate = null;
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-single-cancel" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        await new Promise((resolve) => {
          releaseCancelGate = resolve;
        });
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      if (url === "/api/assessment/run") {
        activeRunSignal = init.signal || null;
        return await new Promise((_, reject) => {
          if (activeRunSignal) {
            if (activeRunSignal.aborted) {
              reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
              return;
            }
            activeRunSignal.addEventListener("abort", () => {
              reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
            });
          }
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await flushMicrotasks();
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // 2a. Active single-run cancel
    const activeSubmitBtn = domEnv.byId.get("assessment-active-form").querySelector('button[type="submit"]');
    const accessSubmitBtn = domEnv.byId.get("assessment-access-form").querySelector('button[type="submit"]');
    const apiSubmitBtn = domEnv.byId.get("assessment-api-form").querySelector('button[type="submit"]');
    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/search";
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();
    const activeCancelBtn = domEnv.byId.get("assessment-active-cancel");
    assert.equal(activeCancelBtn.disabled, false);
    assert.equal(activeSubmitBtn.disabled, true);
    activeCancelBtn.click();
    await flushMicrotasks();
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(activeCancelBtn.disabled, true);
    assert.equal(activeSubmitBtn.disabled, true);
    releaseCancelGate();
    await flushMicrotasks();
    assert.equal(activeSubmitBtn.disabled, false);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /отмен/i);

    // 2b. Access single-run cancel
    releaseCancelGate = null;
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/orders/1";
    domEnv.byId.get("assessment-access-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();
    const accessCancelBtn = domEnv.byId.get("assessment-access-cancel");
    assert.equal(accessCancelBtn.disabled, false);
    assert.equal(accessSubmitBtn.disabled, true);
    accessCancelBtn.click();
    await flushMicrotasks();
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(accessSubmitBtn.disabled, true);
    releaseCancelGate();
    await flushMicrotasks();
    assert.equal(accessSubmitBtn.disabled, false);

    // 2c. API single-run cancel
    releaseCancelGate = null;
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/users";
    const apiBox = domEnv.byId.get("assessment-api-checks-box");
    const firstApiCb = apiBox.querySelector('input[type="checkbox"]');
    firstApiCb.checked = true;
    domEnv.byId.get("assessment-api-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();
    const apiCancelBtn = domEnv.byId.get("assessment-api-cancel");
    assert.equal(apiCancelBtn.disabled, false);
    assert.equal(apiSubmitBtn.disabled, true);
    apiCancelBtn.click();
    await flushMicrotasks();
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(apiSubmitBtn.disabled, true);
    releaseCancelGate();
    await flushMicrotasks();
    assert.equal(apiSubmitBtn.disabled, false);

    // 2d. Queue cancel awaits cancelAssessment() before clearing busy state
    releaseCancelGate = null;
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/q1\nhttps://staging.example.org/q2";
    domEnv.byId.get("assessment-active-start-queue").click();
    await flushMicrotasks();
    const qCancelBtn = domEnv.byId.get("assessment-active-cancel-queue");
    assert.equal(qCancelBtn.disabled, false);
    qCancelBtn.click();
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-active-start-queue").disabled, true);
    releaseCancelGate();
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-active-start-queue").disabled, false);
  });

  it("P1 strips secrets from raw requests/headers, enforces MAX_CHECKS/finding limits & verified guard, and rejects SARIF import if asset is deleted mid-read", async () => {
    const cleanedRaw = stripSecretsFromRawRequest(
      "POST /api/users HTTP/1.1\nHost: api.example.org\nAuthorization: Bearer top-secret\nCookie: sid=abc\nX-Api-Key: secret-key\nContent-Type: application/json\n\n{\"name\":\"alice\"}"
    );
    assert.equal(cleanedRaw.includes("top-secret"), false);
    assert.equal(cleanedRaw.includes("sid=abc"), false);
    assert.equal(cleanedRaw.includes("secret-key"), false);
    assert.match(cleanedRaw, /^POST \/api\/users HTTP\/1\.1/);
    assert.match(cleanedRaw, /Content-Type: application\/json/);
    assert.match(cleanedRaw, /\{"name":"alice"\}/);

    const cleanedHeaders = stripSecretsFromCustomHeaders(
      "Authorization: Bearer abc\nCookie: c=1\nProxy-Authorization: Basic xyz\nX-CSRF-Custom: csrf-1\nX-XSRF: xsrf-1\nX-Credential: cred-1\nX-Passphrase: p1\nAccept: application/json\nX-Custom-Trace: trace-1"
    );
    assert.equal(cleanedHeaders.includes("Bearer abc"), false);
    assert.equal(cleanedHeaders.includes("Cookie:"), false);
    assert.equal(cleanedHeaders.includes("Proxy-Authorization:"), false);
    assert.equal(cleanedHeaders.includes("csrf-1"), false);
    assert.equal(cleanedHeaders.includes("xsrf-1"), false);
    assert.equal(cleanedHeaders.includes("cred-1"), false);
    assert.equal(cleanedHeaders.includes("p1"), false);
    assert.equal(cleanedHeaders, "Accept: application/json\nX-Custom-Trace: trace-1");

    // Pre-seed MAX_CHECKS - 1 entries + open finding so next check tests MAX_CHECKS cap and empty outcomes guard
    const seededChecks = Array.from({ length: MAX_CHECKS - 1 }, (_, idx) => ({
      assetId: "a1",
      kind: "active",
      at: `2026-12-06T12:${String(idx % 60).padStart(2, "0")}:00.000Z`,
      count: 0,
      summary: `old-${idx}`,
      outcomes: [{ scenario: "headers", status: "clear", detail: "ok" }],
    }));
    const seededReport = {
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [
        {
          id: "f-open-1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "Missing CSP",
          evidence: "GET /app",
          recommendation: "Add CSP",
          target_url: "https://staging.example.org/app",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: seededChecks,
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));

    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-sec" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/run") {
        return new Response(
          JSON.stringify({
            ok: true,
            requests: 1,
            results: [],
            findings: [
              {
                rule: "active.oversized",
                severity: "low",
                title: "T".repeat(250),
                evidence: "E".repeat(1600),
                recommendation: "R".repeat(950),
                target_url: "https://staging.example.org/app?token=leak-url",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await flushMicrotasks();

    // Populate raw & custom header fields and enable auto-clear after 200 response
    domEnv.byId.get("assessment-active-raw").value =
      "GET /app HTTP/1.1\nAuthorization: Bearer raw-secret\nAccept: text/html";
    domEnv.byId.get("assessment-access-raw").value =
      "GET /orders/1 HTTP/1.1\nCookie: sid=access-secret\nAccept: application/json";
    domEnv.byId.get("assessment-api-raw").value =
      "POST /api HTTP/1.1\nX-Api-Key: api-secret\nContent-Type: application/json";
    domEnv.byId.get("assessment-api-headers").value =
      "X-Auth-Token: leak\nX-Client-Version: 2.1";
    domEnv.byId.get("assessment-auto-clear-secrets").checked = true;

    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();

    // Active HTTP 200 auto-clear sanitized active-raw; #assessment-clear-secrets sanitizes access/api raw & api-headers too
    assert.equal(domEnv.byId.get("assessment-active-raw").value.includes("raw-secret"), false);
    assert.match(domEnv.byId.get("assessment-active-raw").value, /Accept: text\/html/);
    domEnv.byId.get("assessment-clear-secrets").click();
    assert.equal(domEnv.byId.get("assessment-access-raw").value.includes("access-secret"), false);
    assert.equal(domEnv.byId.get("assessment-api-raw").value.includes("api-secret"), false);
    assert.equal(domEnv.byId.get("assessment-api-headers").value, "X-Client-Version: 2.1");

    const afterRun = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    // Checks reach MAX_CHECKS, and submitting another active check enforces the MAX_CHECKS limit
    assert.equal(afterRun.report.checks.length, MAX_CHECKS);
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Отчёт вмещает до 300 проверок/);
    // Open finding did NOT flip to verified when results/outcomes was empty
    const openFinding = afterRun.report.findings.find((f) => f.id === "f-open-1");
    assert.equal(openFinding.status, "open");
    // New finding fields clamped & secret query redacted
    const clampedFinding = afterRun.report.findings.find((f) => f.rule === "active.oversized");
    assert.ok(clampedFinding.title.length <= 180);
    assert.ok(clampedFinding.evidence.length <= 1400);
    assert.ok(clampedFinding.recommendation.length <= 800);
    assert.equal(clampedFinding.target_url.includes("leak-url"), false);

    // Delete asset mid-SARIF file read -> import must abort without adding orphaned findings
    let releaseSarifRead;
    const sarifGate = new Promise((resolve) => {
      releaseSarifRead = resolve;
    });
    const sarifInput = domEnv.byId.get("assessment-sarif-file");
    sarifInput.files = [
      {
        name: "late.sarif",
        size: 120,
        text: () => sarifGate,
      },
    ];
    const prevCount = afterRun.report.findings.length;
    sarifInput.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    domEnv.byId.get("assessment-delete-asset").click();
    domEnv.doc.getElementById("qwen-dialog-confirm")?.click();
    await flushMicrotasks();
    releaseSarifRead(
      JSON.stringify({
        version: "2.1.0",
        runs: [{ results: [{ ruleId: "xss", level: "error", message: { text: "XSS\ndetail" } }] }],
      })
    );
    await flushMicrotasks();
    const afterDeletedImport = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(afterDeletedImport.report.assets.length, 0);
    assert.equal(afterDeletedImport.report.findings.length, 0);
    assert.equal(afterDeletedImport.report.findings.some((f) => f.rule === "xss"), false);
    assert.ok(domEnv.byId.get("assessment-import-message").textContent.length > 0);
  });

  it("P1 OpenAPI URL mode enforces mutual exclusion, disables parse in-flight, keeps base paths & {id} templates, handles dict sample_query & form sample_body", async () => {
    const sanitizedSpec = sanitizeSpecSummary({
      title: "Orders",
      version: "1.0",
      server_urls: ["/v2", "/internal?api_key=leak", "javascript:alert(1)"],
      endpoints: [],
    });
    assert.deepEqual(sanitizedSpec.server_urls, ["/v2", "/internal?api_key=%5BREDACTED%5D"]);

    let releaseParse;
    const parseCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-openapi-p1" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/openapi-parse") {
        parseCalls.push(JSON.parse(init.body));
        await new Promise((resolve) => {
          releaseParse = resolve;
        });
        return new Response(
          JSON.stringify({
            ok: true,
            spec_summary: {
              title: "Users API",
              version: "2.0",
              server_urls: ["/v2"],
            },
            endpoints: [
              {
                method: "POST",
                path: "/users/{id}/profile",
                url: "/users/{id}/profile",
                summary: "Update user profile",
                sample_query: { expand: "roles", limit: "20" },
                request_content_type: "application/x-www-form-urlencoded",
                sample_body: "name=alice&role=user",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await flushMicrotasks();

    const specTextarea = domEnv.byId.get("assessment-openapi-spec");
    const specUrlInput = domEnv.byId.get("assessment-openapi-url");
    const parseBtn = domEnv.byId.get("assessment-openapi-parse");
    specTextarea.value = '{"openapi":"3.0.1"}';
    specUrlInput.value = "https://staging.example.org/openapi.json";
    parseBtn.click();
    await flushMicrotasks();
    // Mutual exclusion blocks sending both spec_text and spec_url
    assert.equal(parseCalls.length, 0);
    assert.ok(domEnv.byId.get("assessment-openapi-message").textContent.length > 0);

    // Selecting a file clears spec_url
    const specFileInput = domEnv.byId.get("assessment-openapi-file");
    specFileInput.files = [{ name: "api.json", size: 20, text: async () => '{"openapi":"3.0.1"}' }];
    specFileInput.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    assert.equal(specUrlInput.value, "");

    // Use URL mode with base URL path + disabled button guard while request is in flight
    specTextarea.value = "";
    specUrlInput.value = "https://staging.example.org/openapi.json";
    domEnv.byId.get("assessment-openapi-base-url").value = "https://staging.example.org/v2";
    parseBtn.click();
    await flushMicrotasks();
    assert.equal(parseBtn.disabled, true);
    assert.equal(parseCalls.length, 1);
    assert.equal(parseCalls[0].spec_url, "https://staging.example.org/openapi.json");
    assert.equal(Object.hasOwn(parseCalls[0], "spec_text"), false);
    releaseParse();
    await flushMicrotasks();
    assert.equal(parseBtn.disabled, false);

    // Form-encoded sample_body routes to api-raw (keeping api-json-body empty), base path & {id} template preserved, hints shown
    domEnv.byId.get("assessment-openapi-fill-api").click();
    assert.match(domEnv.byId.get("assessment-api-url").value, /^https:\/\/staging\.example\.org\/v2\/users\/(\{id\}|%7Bid%7D)\/profile/);
    assert.match(domEnv.byId.get("assessment-openapi-message").textContent, /\{id\}/);
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, "");
    assert.match(domEnv.byId.get("assessment-api-raw").value, /Content-Type: application\/x-www-form-urlencoded/);
    assert.match(domEnv.byId.get("assessment-api-raw").value, /name=alice&role=user/);

    // Dict sample_query fills query string on active-url and form sample_body fills active-body
    domEnv.byId.get("assessment-openapi-fill-active").click();
    const filledActiveUrl = domEnv.byId.get("assessment-active-url").value;
    assert.match(filledActiveUrl, /expand=roles&limit=20/);
    assert.equal(domEnv.byId.get("assessment-active-body").value, "name=alice&role=user");
  });

  it("keeps local report inputs on background selection and confirms an explicit replacement", async () => {
    const sources = [];
    globalThis.EventSource = class extends EventSource {
      constructor(path) {
        super(path);
        sources.push(this);
      }
    };
    globalThis.fetch = async () => Response.json({});
    const page = initAssessmentPage({ initAuth: false, enableLiveSync: true });
    await page.syncReady;
    const field = (name) => domEnv.byId.get(`assessment-${name}`);
    const note = field("finding-title");
    field("artifact").value = "Local draft";
    field("artifact-file").value = "notes.txt";
    field("manual").open = true;
    note.value = "Unfinished note";
    note.focus();
    note.selectionStart = 2;
    note.selectionEnd = 5;
    const data = JSON.stringify({
      source: "chat", run_id: "first", findings: [{ title: "Imported entry" }],
    });
    for (const listener of sources[0].listeners.get("assessment_finished")) listener({ data });
    assert.equal(field("asset").children.length, 1);
    assert.ok(field("asset").value);
    assert.equal(field("artifact").value, "Local draft");
    assert.equal(field("artifact-file").value, "notes.txt");
    assert.equal(field("manual").open, true);
    assert.equal(domEnv.doc.activeElement, note);
    assert.deepEqual([note.selectionStart, note.selectionEnd], [2, 5]);
    assert.equal(domEnv.sessionStore.getItem("qwen-ui-assessment-v1").includes("Unfinished note"), false);
    const prevId = field("asset").value;
    field("asset-name").value = "New document";
    field("asset-form").requestSubmit();
    domEnv.doc.getElementById("qwen-dialog-cancel").click();
    await flushMicrotasks();
    assert.equal(field("asset").value, prevId);
    assert.equal(note.value, "Unfinished note");
    field("asset-form").requestSubmit();
    domEnv.doc.getElementById("qwen-dialog-confirm").click();
    await flushMicrotasks();
    assert.notEqual(field("asset").value, prevId);
    assert.equal(note.value, "");
    assert.equal(field("artifact").value, "");
    assert.equal(field("manual").open, false);

    const newId = field("asset").value;
    field("finding-severity").value = "high";
    field("asset").value = prevId;
    field("asset").dispatchEvent({ type: "change" });
    domEnv.doc.getElementById("qwen-dialog-cancel").click();
    await flushMicrotasks();
    assert.equal(field("asset").value, newId);
    assert.equal(field("finding-severity").value, "high");
    field("finding-severity").value = "medium";
    field("active-form").dispatchEvent({ type: "input" });
    field("asset").value = prevId;
    field("asset").dispatchEvent({ type: "change" });
    domEnv.doc.getElementById("qwen-dialog-cancel").click();
    await flushMicrotasks();
    assert.equal(field("asset").value, newId);
  });

  it("P1 handles SSE heartbeat/watchdog, bfcache pageshow/visibility recovery, teardown cleanup, cancelled chat skip, start dedup, and ui remote sync banner", async () => {
    const timers = [];
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    let fakeTimerId = 10000;
    const clearedIds = new Set();
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) {
        const id = ++fakeTimerId;
        timers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id > 10000) {
        clearedIds.add(id);
        return;
      }
      origClearTimeout(id);
    };

    try {
      let sseConnections = 0;
      let stateCalls = 0;
      let sseControllers = [];
      globalThis.fetch = async (url) => {
        if (url === "/api/state") {
          stateCalls += 1;
          return new Response(JSON.stringify({ csrf_token: `csrf-live-${stateCalls}`, state_seq: stateCalls }), {
            status: 200,
          });
        }
        if (url === "/api/assessment/catalog" || url === "/api/scope") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (url === "/api/events") {
          sseConnections += 1;
          const encoder = new TextEncoder();
          const stream = new ReadableStream({
            start(controller) {
              sseControllers.push(controller);
              const started = {
                state_seq: 1,
                run_id: "chat-dedup-1",
                source: "chat",
                mode: "api",
                url: "https://staging.example.org/api/orders?api_key=leak-sse",
                status: "running",
              };
              const cancelled = {
                state_seq: 2,
                run_id: "chat-cancelled-1",
                source: "chat",
                mode: "api",
                url: "https://staging.example.org/api/orders",
                status: "cancelled",
                cancelled: true,
                results: [{ scenario: "jwt_none", status: "clear", detail: "HTTP 401" }],
                findings: [],
                requests: 1,
              };
              const remoteUi = {
                state_seq: 3,
                run_id: "ui-remote-1",
                source: "ui",
                mode: "active",
                url: "https://staging.example.org/home",
                status: "completed",
                results: [{ scenario: "headers", status: "clear", detail: "ok" }],
                findings: [],
                requests: 1,
              };
              controller.enqueue(
                encoder.encode(
                  `event: heartbeat\ndata: {}\n\n` +
                    `event: assessment_started\ndata: ${JSON.stringify(started)}\n\n` +
                    `event: assessment_started\ndata: ${JSON.stringify(started)}\n\n` +
                    `event: assessment_finished\ndata: ${JSON.stringify(cancelled)}\n\n` +
                    `event: assessment_finished\ndata: ${JSON.stringify(remoteUi)}\n\n` +
                    `event: resync\ndata: {}\n\n`
                )
              );
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          });
        }
        return new Response("{}", { status: 200 });
      };

      initAssessmentPage({ initAuth: true, enableLiveSync: true });
      await waitForCondition(() => sseConnections >= 1 && domEnv.byId.get("assessment-sync-message").textContent.length > 0);

      assert.ok(sseConnections >= 1);
      // Cancelled chat run not persisted; remote UI run didn't add a duplicate check
      const savedRaw = domEnv.sessionStore.getItem("qwen-ui-assessment-v1");
      const saved = savedRaw ? JSON.parse(savedRaw) : null;
      assert.equal(saved?.report?.checks?.length || 0, 0);
      assert.match(domEnv.byId.get("assessment-sync-message").textContent, /соседней вкладки|другой вкладке|активной/i);
      assert.equal(domEnv.byId.get("assessment-sync-message").textContent.includes("leak-sse"), false);

      // Fire an un-cleared heartbeat/connect watchdog timer -> triggers reconnect
      const activeTimer = timers.find((t) => !clearedIds.has(t.id) && t.delay >= 5000);
      assert.ok(activeTimer);
      const connection = domEnv.byId.get("assessment-connection");
      const reconnect = domEnv.byId.get("assessment-reconnect");
      const draft = domEnv.byId.get("assessment-asset-name");
      draft.value = "Unfinished";
      assert.equal(connection.dataset.status, "connected");
      assert.equal(reconnect.hidden, true);
      const prevConns = sseConnections;
      activeTimer.fn();
      await flushMicrotasks();
      assert.equal(connection.dataset.status, "fallback");
      assert.equal(reconnect.hidden, false);
      reconnect.click();
      reconnect.click();
      await flushMicrotasks();
      assert.equal(sseConnections, prevConns + 1);
      assert.equal(connection.dataset.status, "connected");
      assert.equal(draft.value, "Unfinished");
      assert.ok(domEnv.byId.get("assessment-sync-message").textContent);

      // visibilitychange & bfcache pageshow trigger recovery
      const beforeRecoveryConns = sseConnections;
      const beforeRecoveryStates = stateCalls;
      domEnv.doc.hidden = false;
      Object.defineProperty(domEnv.doc, "visibilityState", {
        configurable: true,
        writable: true,
        value: "visible",
      });
      domEnv.doc.dispatchEvent({ type: "visibilitychange" });
      domEnv.win.dispatchEvent({ type: "pageshow", persisted: true });
      await waitForCondition(() => sseConnections > beforeRecoveryConns || stateCalls > beforeRecoveryStates);
      assert.ok(sseConnections > beforeRecoveryConns || stateCalls > beforeRecoveryStates);

      // Teardown removes listeners so subsequent pageshow/visibilitychange do nothing
      teardownAssessmentPageForTest();
      const postTeardownConns = sseConnections;
      const postTeardownStates = stateCalls;
      domEnv.doc.dispatchEvent({ type: "visibilitychange" });
      domEnv.win.dispatchEvent({ type: "pageshow", persisted: true });
      await flushMicrotasks();
      assert.equal(sseConnections, postTeardownConns);
      assert.equal(stateCalls, postTeardownStates);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });

  it("P2 enforces parseArguments object guard, catalog label sync, WCAG focus preservation, stable live regions, duplicate manual no-save, assetSwitch vs open-report, and safe render fallbacks", async () => {
    // 1. parseArguments rejects JSON arrays
    assert.deepEqual(parseArguments("[1, 2, 3]"), { raw: "[1, 2, 3]" });
    assert.deepEqual(parseArguments('{"url":"https://example.org"}'), { url: "https://example.org" });

    // 2. Wrap an existing api-check in <label> to verify catalog sync updates existing labels cleanly
    const apiChecksBox = domEnv.byId.get("assessment-api-checks-box");
    const existingOpenApiCb = [...apiChecksBox.querySelectorAll('input[name="api-check"]')].find(
      (n) => n.value === "openapi_inventory"
    );
    const labelWrap = domEnv.doc.createElement("label");
    existingOpenApiCb.replaceWith(labelWrap);
    labelWrap.append(existingOpenApiCb, " Устаревшая подпись");
    existingOpenApiCb.checked = true;

    // 2b. Verify renderAssessmentReportView handles missing CHECKS/SEVERITIES/SOURCES and invalid dates cleanly
    const elLookup = (name) => domEnv.doc.getElementById(`assessment-${name}`);
    renderAssessmentReportView({
      el: elLookup,
      dateFormat: new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" }),
      report: {
        version: 1,
        assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
        findings: [
          {
            id: "f-unknown-1",
            assetId: "a1",
            source: "unknown-src",
            rule: "custom.rule.1",
            severity: "custom-sev",
            title: "Fallback finding",
            evidence: "ev",
            recommendation: "",
            status: "open",
            updatedAt: "2026-12-06T12:00:00.000Z",
          },
        ],
        checks: [
          {
            assetId: "a1",
            kind: "unknown-kind",
            at: "not-a-valid-date",
            count: 1,
            summary: "unknown check summary",
          },
        ],
      },
      assetId: "a1",
      filters: { severity: "all", owasp: "all", source: "all", status: "all" },
      hasReportData: true,
      assessmentBusy: false,
      callbacks: {},
    });
    assert.equal(domEnv.byId.get("assessment-findings").textContent.includes("undefined"), false);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /custom-sev · unknown-src/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /unknown-kind/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /not-a-valid-date/);

    // Pre-seed valid saved report so UI interactive checks exercise catalog sync, manual finding dedup/tags, focus & assetSwitch
    const seededReport = {
      version: 1,
      assets: [
        { id: "a1", name: "https://staging.example.org", scope: "" },
        { id: "a2", name: "https://second.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f-edge-1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "First finding",
          evidence: "ev 1",
          recommendation: "",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
        {
          id: "f-edge-2",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          title: "Second finding",
          evidence: "ev 2",
          recommendation: "",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "http",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
        },
      ],
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));

    let releaseRunGate;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-p2-ux" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog") {
        return new Response(
          JSON.stringify({
            api: {
              checks: ["openapi_inventory", "new_p2_probe"],
              labels: {
                openapi_inventory: "OpenAPI инвентаризация и схема",
                new_p2_probe: "Новая проба каталога",
              },
            },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/run") {
        return await new Promise((resolve) => {
          releaseRunGate = () => resolve(new Response(JSON.stringify({ ok: true, requests: 0, results: [], findings: [] }), { status: 200 }));
        });
      }
      if (url === "/api/assessment/cancel") {
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true, enableLiveSync: true });
    await page.syncReady;
    await flushMicrotasks();

    // Existing checkbox label synced from catalog while keeping .checked state
    assert.match(labelWrap.textContent, /OpenAPI инвентаризация и схема/);
    assert.equal(existingOpenApiCb.checked, true);

    // 3. Stable aria-live / role semantics on message(): error keeps role="status" (never flips to alert)
    const manualMsg = domEnv.byId.get("assessment-manual-message");
    manualMsg.setAttribute("role", "status");
    domEnv.byId.get("assessment-finding-title").value = "";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.equal(manualMsg.dataset.error, "true");
    assert.equal(manualMsg.getAttribute("role"), "status");

    // 4. Duplicate manual finding skips save(), while new finding saves OWASP + CWE
    const rawBeforeDup = domEnv.sessionStore.getItem("qwen-ui-assessment-v1");
    domEnv.byId.get("assessment-finding-title").value = "Second finding";
    domEnv.byId.get("assessment-finding-severity").value = "low";
    domEnv.byId.get("assessment-finding-evidence").value = "ev 2";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.match(manualMsg.textContent, /уже есть/i);
    assert.equal(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"), rawBeforeDup);

    domEnv.byId.get("assessment-finding-title").value = "Manual tagged finding";
    domEnv.byId.get("assessment-finding-severity").value = "high";
    domEnv.byId.get("assessment-finding-owasp").value = "API1:2023";
    domEnv.byId.get("assessment-finding-cwe").value = "CWE-639";
    domEnv.byId.get("assessment-finding-evidence").value = "GET /api/orders/2 returned owner data";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.match(manualMsg.textContent, /Находка сохранена/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /API1:2023/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /CWE-639/);

    // 5. Deleting a finding while focused preserves focus on remaining finding button or empty fallback
    const findingsList = domEnv.byId.get("assessment-findings");
    const firstDeleteBtn = findingsList.children[0].querySelector(".assessment-finding-delete");
    firstDeleteBtn.focus();
    assert.equal(domEnv.doc.activeElement, firstDeleteBtn);
    firstDeleteBtn.click();
    domEnv.doc.getElementById("qwen-dialog-confirm")?.click();
    await flushMicrotasks();
    assert.ok(findingsList.contains(domEnv.doc.activeElement));

    // Delete remaining findings -> focus moves to empty fallback element
    while (findingsList.children.length > 0) {
      const btn = findingsList.children[0].querySelector(".assessment-finding-delete");
      btn.focus();
      btn.click();
      domEnv.doc.getElementById("qwen-dialog-confirm")?.click();
      await flushMicrotasks();
    }
    assert.equal(domEnv.doc.activeElement, domEnv.byId.get("assessment-findings-empty"));

    // 6. Pause -> Resume -> Cancel focus preservation
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/q1\nhttps://staging.example.org/q2";
    const startQ = domEnv.byId.get("assessment-active-start-queue");
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelQBtn = domEnv.byId.get("assessment-active-cancel-queue");
    startQ.click();
    await flushMicrotasks();
    pauseBtn.focus();
    pauseBtn.click();
    assert.equal(domEnv.doc.activeElement, resumeBtn);
    resumeBtn.click();
    assert.equal(domEnv.doc.activeElement, pauseBtn);
    cancelQBtn.focus();
    cancelQBtn.click();
    assert.equal(domEnv.doc.activeElement, domEnv.byId.get("assessment-active-message"));
    releaseRunGate();
    await flushMicrotasks();
    assert.equal(domEnv.doc.activeElement, startQ);

    // 7. Switching assetSelect mid open-report read must NOT abort open-report
    let resolveReportFile;
    const reportGate = new Promise((resolve) => {
      resolveReportFile = resolve;
    });
    const reportFileInput = domEnv.byId.get("assessment-report-file");
    reportFileInput.files = [
      {
        name: "imported.json",
        size: 160,
        text: () => reportGate,
      },
    ];
    reportFileInput.dispatchEvent({ type: "change" });
    await flushMicrotasks();
    const assetSelectEl = domEnv.byId.get("assessment-asset");
    assetSelectEl.value = "a2";
    assetSelectEl.dispatchEvent(new Event("change"));
    resolveReportFile(
      JSON.stringify({
        version: 1,
        assets: [{ id: "imp-1", name: "https://imported.example.org", scope: "" }],
        findings: [],
        checks: [],
      })
    );
    await flushMicrotasks();
    domEnv.doc.getElementById("qwen-dialog-confirm")?.click();
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-report-message").textContent, "Отчёт открыт.");
    const loadedSaved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(loadedSaved.report.assets[0].name, "https://imported.example.org");
  });

  it("enforces >4 MiB report file & >32 outcomes bounds in checkedReport and supports PUT/PATCH/DELETE queue pause/stop with source==='ui' sync", async () => {
    // 1. readJsonFile enforces MAX_REPORT_BYTES (4 MiB)
    assert.equal(MAX_REPORT_BYTES, 4 * 1024 * 1024);
    await assert.rejects(
      () => readJsonFile({ size: MAX_REPORT_BYTES + 1, text: async () => "{}" }),
      /4096 КиБ/
    );

    // 2. checkedReport rejects >32 outcomes and >MAX_ASSETS / >MAX_FINDINGS / >MAX_CHECKS bounds
    const makeOutcome = () => ({ scenario: "headers", status: "clear", detail: "ok" });
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: [],
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "too many outcomes",
              outcomes: Array.from({ length: MAX_OUTCOMES + 1 }, makeOutcome),
            },
          ],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: Array.from({ length: MAX_ASSETS + 1 }, (_, i) => ({
            id: `a-${i}`,
            name: `https://a-${i}.example.org`,
            scope: "",
          })),
          findings: [],
          checks: [],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: Array.from({ length: MAX_FINDINGS + 1 }, (_, i) => ({
            id: `f-${i}`,
            assetId: "a1",
            source: "manual",
            rule: "MANUAL",
            severity: "low",
            title: "t",
            evidence: "e",
            recommendation: "",
            status: "open",
            updatedAt: "2026-12-06T12:00:00.000Z",
          })),
          checks: [],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: [],
          checks: Array.from({ length: MAX_CHECKS + 1 }, () => ({
            assetId: "a1",
            kind: "http",
            at: "2026-12-06T12:00:00.000Z",
            count: 0,
            summary: "ok",
          })),
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );

    // 3. Queue Pause/Stop with mutating methods (PUT/PATCH/DELETE) + remote source === 'ui' SSE sync
    const putPayload = buildActivePayload({
      url: "https://staging.example.org/items/1",
      methodValue: "PUT:json",
      body: '{"name":"x"}',
      parameter: "name",
      scenarios: ["reflection"],
      delayMs: "0",
    });
    assert.equal(putPayload.request_method, "PUT");
    const delPayload = buildActivePayload({
      url: "https://staging.example.org/items/1",
      methodValue: "DELETE:json",
      body: '{"confirm":"yes"}',
      parameter: "confirm",
      scenarios: ["reflection"],
      delayMs: "0",
    });
    assert.equal(delPayload.request_method, "DELETE");

    let runCalls = [];
    let cancelCalls = 0;
    let sseController = null;
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-mut-q", state_seq: 1 }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/events") {
        const stream = new ReadableStream({
          start(controller) {
            sseController = controller;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }
      if (url === "/api/assessment/cancel") {
        cancelCalls += 1;
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      const parsedBody = JSON.parse(init.body);
      runCalls.push(parsedBody);
      return new Response(
        JSON.stringify({
          requests: 1,
          method: parsedBody.request_method,
          results: [{ scenario: "reflection", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true, enableLiveSync: true });
    await page.syncReady;
    await flushMicrotasks();

    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/orders";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "PATCH:json";
    methodEl.dispatchEvent(new Event("change"));
    domEnv.byId.get("assessment-active-body").value = '{"note":"ok"}';
    domEnv.byId.get("assessment-active-parameter").value = "note";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-delay").value = "20";
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/orders/1\nhttps://staging.example.org/orders/2";

    const startBtn = domEnv.byId.get("assessment-active-start-queue");
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelBtn = domEnv.byId.get("assessment-active-cancel-queue");

    startBtn.click();
    await flushMicrotasks();
    pauseBtn.click();
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, false);

    await waitForCondition(() => runCalls.length === 1);
    assert.equal(runCalls.length, 1);
    assert.equal(runCalls[0].request_method, "PATCH");

    // Simulate remote UI SSE assessment_finished while local mutating queue is paused (suppressed while busy)
    const enc = new TextEncoder();
    sseController.enqueue(
      enc.encode(
        `event: assessment_finished\ndata: ${JSON.stringify({
          state_seq: 2,
          run_id: "remote-ui-mut-1",
          source: "ui",
          mode: "api",
          url: "https://staging.example.org/orders/remote",
          status: "completed",
          results: [{ scenario: "mass_assignment", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
          requests: 1,
        })}\n\n`
      )
    );
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-sync-message").textContent, "");

    // Stop paused PATCH queue -> emits /api/assessment/cancel and preserves 1 recorded check
    cancelBtn.click();
    await waitForCondition(() => cancelCalls === 1 && !domEnv.byId.get("assessment-active-start-queue").disabled);
    assert.equal(cancelCalls, 1);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Серия отменена после 1 проверок/);

    // Now that local queue is idle, a subsequent remote source === 'ui' completion surfaces sync banner without duplicating checks
    sseController.enqueue(
      enc.encode(
        `event: assessment_finished\ndata: ${JSON.stringify({
          state_seq: 3,
          run_id: "remote-ui-mut-2",
          source: "ui",
          mode: "api",
          url: "https://staging.example.org/orders/remote-2",
          status: "completed",
          results: [{ scenario: "mass_assignment", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
          requests: 1,
        })}\n\n`
      )
    );
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /другой вкладке завершена/i);
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.checks.length, 1);
    assert.equal(saved.report.checks[0].method, "PATCH");
  });

  it("falls back to HTTP /api/state?since_seq polling in assessment_sync when SSE drops and stops polling once SSE recovers", async () => {
    const timers = [];
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    let fakeId = 70000;
    const clearedIds = new Set();
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 500) {
        const id = ++fakeId;
        timers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id >= 70000) {
        clearedIds.add(id);
        return;
      }
      origClearTimeout(id);
    };

    try {
      domEnv.restore();
      domEnv = installMockDom({ search: "?token=assess-poll-tok", cookieEnabled: false });
      installAssessmentDom(domEnv);
      domEnv.byId.get("assessment-scope-viewer").open = true;

      const stateUrls = [];
      let sseMode = "fallback";
      let pollCounter = 0;
      globalThis.fetch = async (url) => {
        if (url === "/api/events") {
          if (sseMode === "fallback") {
            return new Response("busy", { status: 503 });
          }
          const enc = new TextEncoder();
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(enc.encode(`event: snapshot\ndata: ${JSON.stringify({ state_seq: 10, csrf_token: "csrf-rec" })}\n\n`));
            },
          });
          return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } });
        }
        if (String(url).startsWith("/api/state")) {
          stateUrls.push(url);
          pollCounter += 1;
          if (pollCounter === 1) {
            return new Response(
              JSON.stringify({
                state_seq: 9,
                csrf_token: "csrf-poll-9",
                scope: { content: "## Разрешённые цели\n- http://127.0.0.1:9999", dirty_since_session: false },
              }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({ unchanged: true, state_seq: 9, csrf_token: "csrf-poll-9" }),
            { status: 200 }
          );
        }
        if (url === "/api/assessment/catalog") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response("{}", { status: 200 });
      };

      initAssessmentPage({ initAuth: true, enableLiveSync: true });
      await waitForCondition(
        () => stateUrls.length >= 1 && domEnv.byId.get("assessment-scope-raw").textContent.includes("127.0.0.1:9999")
      );

      // First fallback poll hit /api/state and updated open scope viewer
      assert.equal(stateUrls[0], "/api/state");
      assert.match(domEnv.byId.get("assessment-scope-raw").textContent, /127\.0\.0\.1:9999/);

      // Second scheduled poll tick uses ?since_seq=9 and handles unchanged: true cleanly
      const pollTimer = timers.find((t) => !clearedIds.has(t.id) && t.delay === 1500);
      assert.ok(pollTimer, "Expected assessment HTTP poll timer");
      clearedIds.add(pollTimer.id);
      await pollTimer.fn();
      assert.equal(stateUrls[1], "/api/state?since_seq=9");
      assert.match(domEnv.byId.get("assessment-scope-raw").textContent, /127\.0\.0\.1:9999/);

      // When SSE recovers, polling stops cleanly
      sseMode = "ok";
      const sseRetry = timers.find((t) => !clearedIds.has(t.id) && t.delay === 800);
      assert.ok(sseRetry, "Expected SSE retry timer");
      clearedIds.add(sseRetry.id);
      sseRetry.fn();
      await waitForCondition(() => timers.filter((t) => !clearedIds.has(t.id) && t.delay === 1500).length === 0);
      const activePollTimers = timers.filter((t) => !clearedIds.has(t.id) && t.delay === 1500);
      assert.equal(activePollTimers.length, 0);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });

  it("P0 clears stale retest override fields, locks asset/draft controls while busy, and guards clearFormCredentials on asset switch", async () => {
    // 1. Direct prepareRetestForm unit checks: fail-closed URL validation keeps inputs, valid call clears overrides
    const rawEl = { value: "POST /stale HTTP/1.1\n\nold" };
    const bodyEl = { value: '{"stale":true}' };
    const jsonBodyEl = { value: '{"old":1}' };
    const customHeadersEl = { value: "X-Old: 1" };
    const readbackUrlEl = { value: "https://staging.example.org/stale-readback" };
    const paramEl = { value: "old_param" };
    const badRes = prepareRetestForm({
      finding: { source: "active", rule: "active.csp", target_url: "https://staging.example.org/a" },
      urlEl: { value: "bad url", checkValidity: () => false },
      rawEl,
      bodyEl,
      formEl: { querySelectorAll: () => [] },
    });
    assert.equal(badRes.ok, false);
    assert.equal(rawEl.value, "POST /stale HTTP/1.1\n\nold");
    assert.equal(bodyEl.value, '{"stale":true}');

    const okRes = prepareRetestForm({
      finding: { source: "active", rule: "active.csp", target_url: "https://staging.example.org/a" },
      urlEl: { value: "", checkValidity: () => true },
      methodEl: { value: "GET:query" },
      parameterEl: paramEl,
      rawEl,
      bodyEl,
      jsonBodyEl,
      customHeadersEl,
      readbackUrlEl,
      formEl: { querySelectorAll: () => [{ value: "headers", checked: false, disabled: false }] },
    });
    assert.equal(okRes.ok, true);
    assert.equal(rawEl.value, "");
    assert.equal(bodyEl.value, "");
    assert.equal(jsonBodyEl.value, "");
    assert.equal(customHeadersEl.value, "");
    assert.equal(readbackUrlEl.value, "");
    assert.equal(paramEl.value, "");

    // 2. Integrated assessment page: busy locks asset/draft buttons, retest clears stale overrides, asset switch preserves new secrets
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=assess-p0-tok", cookieEnabled: false });
    installAssessmentDom(domEnv);

    const resolvers = [];
    const sentPayloads = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-p0-locks" }), { status: 200 });
      }
      if (url === "/api/assessment/run") {
        sentPayloads.push(JSON.parse(init.body));
        return new Promise((resolve) => {
          resolvers.push(resolve);
        });
      }
      return new Response("{}", { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await flushMicrotasks();

    // Create two assets (a1, a2)
    domEnv.byId.get("assessment-asset-name").value = "https://asset-one.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    domEnv.byId.get("assessment-asset-name").value = "https://asset-two.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    const assetSelect = domEnv.byId.get("assessment-asset");
    const assetOneId = assetSelect.children[0].value;
    const assetTwoId = assetSelect.children[1].value;
    assert.equal(assetSelect.value, assetTwoId);

    // Run an API check on assetTwo to generate an api.json-exposure finding, while seeding stale fields
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "json_exposure";
    }
    domEnv.byId.get("assessment-api-url").value = "https://asset-two.example.org/api/items";
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();

    // While in-flight, asset/rename/delete/open-report/reset-draft controls MUST be disabled
    assert.equal(domEnv.byId.get("assessment-asset").disabled, true);
    assert.equal(domEnv.byId.get("assessment-rename-asset").disabled, true);
    assert.equal(domEnv.byId.get("assessment-delete-asset").disabled, true);
    assert.equal(domEnv.byId.get("assessment-open-report").disabled, true);
    assert.equal(domEnv.byId.get("assessment-reset-draft").disabled, true);

    resolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ check: "json_exposure", status: "finding", detail: "Находок: 1" }],
          findings: [
            {
              rule: "api.debug-error",
              severity: "medium",
              title: "Debug error exposure",
              evidence: "GET /api/items",
              recommendation: "Hide debug tracebacks",
              target_url: "https://asset-two.example.org/api/items",
              method: "GET",
            },
          ],
        }),
        { status: 200 }
      )
    );
    await flushMicrotasks();

    // Once finished, asset/draft controls unlock cleanly
    assert.equal(domEnv.byId.get("assessment-asset").disabled, false);
    assert.equal(domEnv.byId.get("assessment-delete-asset").disabled, false);
    assert.equal(domEnv.byId.get("assessment-open-report").disabled, false);
    assert.equal(domEnv.byId.get("assessment-reset-draft").disabled, false);

    // Replacing a populated form requires explicit confirmation.
    domEnv.byId.get("assessment-api-raw").value = "DELETE /stale HTTP/1.1\nHost: stale.example.org";
    domEnv.byId.get("assessment-api-json-body").value = '{"stale":true}';
    domEnv.byId.get("assessment-api-headers").value = "X-Stale: 1";
    domEnv.byId.get("assessment-api-readback-url").value = "https://asset-two.example.org/stale-rb";

    const replaceButton = domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn");
    replaceButton.click();
    domEnv.doc.getElementById("qwen-dialog-cancel").click();
    await flushMicrotasks();
    assert.equal(sentPayloads.length, 1);
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, '{"stale":true}');
    replaceButton.click();
    domEnv.doc.getElementById("qwen-dialog-confirm").click();
    await flushMicrotasks();

    assert.equal(domEnv.byId.get("assessment-api-raw").value, "");
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, "");
    assert.equal(domEnv.byId.get("assessment-api-headers").value, "");
    assert.equal(domEnv.byId.get("assessment-api-readback-url").value, "");
    assert.equal(sentPayloads.at(-1).raw_request, undefined);
    assert.equal(sentPayloads.at(-1).custom_headers, undefined);
    assert.equal(sentPayloads.at(-1).json_body, "");
    assert.equal(sentPayloads.at(-1).readback_url, "");

    const reportKey = "qwen-ui-assessment-v1";
    const savedBefore = domEnv.sessionStore.getItem(reportKey);
    const byId = (id) => domEnv.byId.get(`assessment-${id}`);
    assert.equal(byId("busy-note").hidden, false);
    for (const id of ["import", "import-chat", "bulk-delete", "finding-submit", "check-submit"]) {
      assert.equal(byId(id).disabled, true, id);
    }
    byId("finding-title").value = "Draft";
    byId("finding-evidence").value = "Still editing";
    byId("finding-form").requestSubmit();
    byId("check-form").dispatchEvent({ type: "submit" });
    byId("search-filter").dispatchEvent({ type: "search" });
    const deleteBtn = byId("findings").querySelector(".assessment-finding-delete");
    assert.equal(deleteBtn.disabled, true);
    assert.equal(byId("findings").querySelector("select").disabled, true);
    deleteBtn.dispatchEvent({ type: "click" });
    assert.equal(domEnv.doc.getElementById("qwen-confirm-dialog"), null);
    assert.equal(domEnv.sessionStore.getItem(reportKey), savedBefore);
    assert.equal(byId("finding-title").value, "Draft");
    byId("finding-form").reset();

    // Confirm busy guard blocks #assessment-asset change, then switch active asset via creating a new asset mid-flight
    // and ensure completing the stale asset's check does NOT clear credentials entered for the new active asset!
    domEnv.byId.get("assessment-auto-clear-secrets").checked = true;
    assetSelect.disabled = false;
    assetSelect.value = assetOneId;
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(assetSelect.value, assetTwoId);

    domEnv.byId.get("assessment-asset-name").value = "https://asset-three.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    assert.notEqual(assetSelect.value, assetTwoId);
    domEnv.byId.get("assessment-api-authorization").value = "Bearer asset-three-secret";

    resolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ check: "json_exposure", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await flushMicrotasks();
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer asset-three-secret");
    assert.equal(byId("busy-note").hidden, true);
    assert.equal(byId("finding-submit").disabled, false);
    assert.equal(byId("import").disabled, false);
  });

  it("Wave 2 UX: raw request live extraction, Cookie hint, profile auto-save, status focus restore, OpenAPI conflict, and chat import", async () => {
    assert.equal(
      extractUrlFromRawRequest("POST /api/items?page=2 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"),
      "http://127.0.0.1:8080/api/items?page=2"
    );
    assert.equal(
      extractUrlFromRawRequest("PUT https://staging.example.org/v2/users HTTP/1.1\r\nHost: ignored"),
      "https://staging.example.org/v2/users"
    );

    const sentRuns = [];
    let fetchMode = "initial";
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        if (fetchMode === "chat_import") {
          return new Response(
            JSON.stringify({
              csrf_token: "csrf-w2-assess",
              messages: [
                {
                  id: "m-call-1",
                  role: "assistant",
                  tool_calls: [
                    {
                      id: "tc-chat-1",
                      function: {
                        name: "assessment_run",
                        arguments: JSON.stringify({
                          mode: "api",
                          url: "https://imported.example.org/api/orders",
                          request_method: "GET",
                        }),
                      },
                    },
                  ],
                },
                {
                  id: "m-res-1",
                  role: "tool",
                  name: "assessment_run",
                  tool_call_id: "tc-chat-1",
                  ts: "2026-12-14T12:15:00Z",
                  content: JSON.stringify({
                    run_id: "chat-run-1",
                    requests: 1,
                    results: [{ check: "json_exposure", status: "finding", detail: "Found 1" }],
                    findings: [
                      {
                        severity: "high",
                        title: "Imported finding",
                        evidence: "GET /api/orders",
                        recommendation: "Require auth",
                      },
                    ],
                  }),
                },
                {
                  id: "m-res-cancel",
                  role: "tool",
                  name: "assessment_run",
                  tool_call_id: "tc-chat-cancel",
                  ts: "2026-12-14T12:16:00Z",
                  content: JSON.stringify({ cancelled: true, status: "cancelled", results: [] }),
                },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ csrf_token: "csrf-w2-assess" }), { status: 200 });
      }
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      sentRuns.push({ url, body: JSON.parse(init.body || "{}") });
      return new Response(
        JSON.stringify({ requests: 1, results: [{ check: "ok", status: "clear", detail: "OK" }], findings: [] }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    // Create asset for manual & raw checks
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // 1) Profile role auto-saves dirty credentials when switching roles without clicking Save
    const roleSelect = domEnv.byId.get("assessment-profile-role");
    const profAuth = domEnv.byId.get("assessment-profile-auth");
    const profCookie = domEnv.byId.get("assessment-profile-cookie");
    roleSelect.value = "admin";
    profAuth.value = "Bearer unsaved-admin";
    profCookie.value = "sid=unsaved-admin";
    roleSelect.value = "user_a";
    roleSelect.dispatchEvent(new Event("change"));
    assert.match(domEnv.byId.get("assessment-profile-message").textContent, /автоматически сохранён/);
    assert.equal(profAuth.value, "");
    roleSelect.value = "admin";
    roleSelect.dispatchEvent(new Event("change"));
    assert.equal(profAuth.value, "Bearer unsaved-admin");
    assert.equal(profCookie.value, "sid=unsaved-admin");

    // 2) Live raw request extraction updates method, URL, requiredness, and jwt_none Cookie hint
    const activeUrl = domEnv.byId.get("assessment-active-url");
    const activeRaw = domEnv.byId.get("assessment-active-raw");
    activeUrl.value = "";
    activeRaw.value = "POST /v1/login HTTP/1.1\r\nHost: staging.example.org\r\nContent-Type: application/json\r\n\r\n{\"u\":\"a\"}";
    activeRaw.dispatchEvent({ type: "input" });
    assert.equal(domEnv.byId.get("assessment-active-method").value, "POST:json");
    assert.equal(activeUrl.value, "https://staging.example.org/v1/login");
    assert.equal(activeUrl.required, false);

    const apiRaw = domEnv.byId.get("assessment-api-raw");
    const apiUrl = domEnv.byId.get("assessment-api-url");
    apiUrl.value = "";
    const jwtBox = [...domEnv.byId.get("assessment-api-checks-box").querySelectorAll('input[name="api-check"]')]
      .find((cb) => cb.value === "jwt_none");
    jwtBox.checked = true;
    apiRaw.value = "PATCH /api/orders/7 HTTP/1.1\r\nHost: staging.example.org\r\nCookie: sid=demo\r\n\r\n{}";
    apiRaw.dispatchEvent({ type: "input" });
    assert.equal(domEnv.byId.get("assessment-api-method").value, "PATCH");
    assert.equal(apiUrl.value, "https://staging.example.org/api/orders/7");
    assert.equal(apiUrl.required, false);
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /очистите поле Cookie/);

    // Bugfix check: access-form and api-form submit extract overrides for their OWN panels (not active)
    const accessUrl = domEnv.byId.get("assessment-access-url");
    const accessRaw = domEnv.byId.get("assessment-access-raw");
    accessUrl.value = "";
    accessRaw.value = "DELETE /api/orders/99 HTTP/1.1\r\nHost: staging.example.org\r\n\r\n";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await flushMicrotasks();
    assert.equal(accessUrl.value, "https://staging.example.org/api/orders/99");
    assert.equal(domEnv.byId.get("assessment-access-method").value, "DELETE");
    assert.equal(sentRuns.at(-1).url, "/api/assessment/run");
    assert.equal(sentRuns.at(-1).body.mode, "access");
    assert.equal(sentRuns.at(-1).body.request_method, "DELETE");

    apiUrl.value = "";
    apiRaw.value = "PUT /api/items/5 HTTP/1.1\r\nHost: staging.example.org\r\n\r\n{}";
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await flushMicrotasks();
    assert.equal(apiUrl.value, "https://staging.example.org/api/items/5");
    assert.equal(domEnv.byId.get("assessment-api-method").value, "PUT");
    assert.equal(sentRuns.at(-1).url, "/api/assessment/run");
    assert.equal(sentRuns.at(-1).body.mode, "api");
    assert.equal(sentRuns.at(-1).body.request_method, "PUT");

    // 3) Manual finding status change re-renders and keeps focus on the finding's status select
    domEnv.byId.get("assessment-finding-title").value = "Focus Check Finding";
    domEnv.byId.get("assessment-finding-evidence").value = "GET /items -> 200";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    const statusSel = domEnv.byId.get("assessment-findings").querySelector("select");
    assert.ok(statusSel);
    statusSel.focus();
    statusSel.value = "fixed";
    statusSel.dispatchEvent(new Event("change"));
    const restoredSel = domEnv.byId.get("assessment-findings").querySelector("select");
    assert.equal(domEnv.doc.activeElement, restoredSel);
    assert.equal(restoredSel.value, "fixed");

    // 4) OpenAPI conflict banner shows when both spec text and URL exist, and clear buttons resolve it
    const specEl = domEnv.byId.get("assessment-openapi-spec");
    const specUrlEl = domEnv.byId.get("assessment-openapi-url");
    const conflictBox = domEnv.byId.get("assessment-openapi-conflict");
    specEl.value = '{"openapi":"3.0.0"}';
    specUrlEl.value = "https://staging.example.org/openapi.json";
    specUrlEl.dispatchEvent({ type: "input" });
    assert.equal(conflictBox.hidden, false);
    domEnv.byId.get("assessment-openapi-clear-url").click();
    assert.equal(specUrlEl.value, "");
    assert.equal(conflictBox.hidden, true);
    specUrlEl.value = "https://staging.example.org/openapi.json";
    specUrlEl.dispatchEvent({ type: "input" });
    assert.equal(conflictBox.hidden, false);
    domEnv.byId.get("assessment-openapi-clear-spec").click();
    assert.equal(specEl.value, "");
    assert.equal(conflictBox.hidden, true);

    // 5) Import chat assessments merges tool_calls + results, skips cancelled, and deduplicates repeats
    fetchMode = "chat_import";
    domEnv.byId.get("assessment-import-chat").click();
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /Импортировано проверок из чата: 1/);
    const assetSelectEl = domEnv.byId.get("assessment-asset");
    const importedOpt = Array.from(assetSelectEl.children || []).find((opt) =>
      String(opt.textContent || "").includes("imported.example.org")
    );
    assert.ok(importedOpt, "Expected auto-created asset option for imported.example.org");
    assetSelectEl.value = importedOpt.value;
    assetSelectEl.dispatchEvent(new Event("change"));
    assert.ok(
      domEnv.byId.get("assessment-findings").textContent.includes("Imported finding")
    );
    domEnv.byId.get("assessment-import-chat").click();
    await flushMicrotasks();
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /Новых проверок из чата/);
  });
});

describe("VncClient RFB 3.8 protocol", () => {
  function makeTestCanvas() {
    const ops = [];
    const ctx = {
      createImageData(w, h) {
        return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
      },
      putImageData(img, x, y) {
        ops.push({ type: "putImageData", x, y, width: img.width, height: img.height, data: new Uint8Array(img.data) });
      },
      drawImage(_src, sx, sy, sw, sh, dx, dy, dw, dh) {
        ops.push({ type: "drawImage", sx, sy, sw, sh, dx, dy, dw, dh });
      },
    };
    const canvas = {
      width: 0,
      height: 0,
      getContext(kind) {
        return kind === "2d" ? ctx : null;
      },
    };
    return { canvas, ctx, ops };
  }

  function makeFakeWebSocketClass() {
    const instances = [];
    class FakeWebSocket {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSING = 2;
      static CLOSED = 3;

      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = FakeWebSocket.CONNECTING;
        this.sent = [];
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
        instances.push(this);
      }

      send(data) {
        this.sent.push(new Uint8Array(data));
      }

      close(code = 1000, reason = "") {
        if (this.readyState === FakeWebSocket.CLOSED) return;
        this.readyState = FakeWebSocket.CLOSED;
        this.onclose?.({ code, reason, wasClean: true });
      }

      triggerOpen() {
        this.readyState = FakeWebSocket.OPEN;
        this.onopen?.({});
      }

      triggerMessage(bytes) {
        const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        this.onmessage?.({ data: u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) });
      }
    }
    return { FakeWebSocket, instances };
  }

  function buildServerInit(width, height, name = "QwenBrowser") {
    const nameBytes = new TextEncoder().encode(name);
    const buf = new Uint8Array(24 + nameBytes.length);
    const dv = new DataView(buf.buffer);
    dv.setUint16(0, width, false);
    dv.setUint16(2, height, false);
    buf[4] = 32; // bpp
    buf[5] = 24; // depth
    buf[6] = 0;  // little endian
    buf[7] = 1;  // true-color
    dv.setUint16(8, 255, false);
    dv.setUint16(10, 255, false);
    dv.setUint16(12, 255, false);
    buf[14] = 0;
    buf[15] = 8;
    buf[16] = 16;
    dv.setUint32(20, nameBytes.length, false);
    buf.set(nameBytes, 24);
    return buf;
  }

  it("completes RFB 3.8 handshake, renders Raw/CopyRect/Zlib frames, handles resize/pause/clipboard, and tears down zlib without Z_BUF_ERROR", async () => {
    const { VncClient, domEventToKeysym } = await import("../web/modules/vnc_client.js");
    const zlib = await import("node:zlib");
    const { FakeWebSocket, instances } = makeFakeWebSocketClass();
    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWebSocket;

    const { canvas, ops } = makeTestCanvas();
    const resizes = [];
    const states = [];
    const errors = [];
    const unhandled = [];
    const onUnhandled = (err) => unhandled.push(err);
    process.on("unhandledRejection", onUnhandled);

    try {
      const client = new VncClient(canvas, {
        onResize: (w, h) => resizes.push([w, h]),
        onStateChange: (st) => states.push(st),
        onError: (e) => errors.push(e),
      });

      client.connect("ws://127.0.0.1:9999/api/browser/ws?ticket=abc");
      assert.equal(instances.length, 1);
      const ws = instances[0];
      assert.equal(ws.binaryType, "arraybuffer");

      ws.triggerOpen();
      ws.triggerMessage(new TextEncoder().encode("RFB 003.008\n"));
      await flushMicrotasks();
      assert.equal(new TextDecoder().decode(ws.sent.shift()), "RFB 003.008\n");

      // Security types: count=1, type=1 (None)
      ws.triggerMessage(new Uint8Array([1, 1]));
      await flushMicrotasks();
      assert.deepEqual(Array.from(ws.sent.shift()), [1]);

      // SecurityResult OK (0)
      ws.triggerMessage(new Uint8Array([0, 0, 0, 0]));
      await flushMicrotasks();
      // ClientInit (shared=1)
      assert.deepEqual(Array.from(ws.sent.shift()), [1]);

      // ServerInit 4x4 split into two tiny TCP/WS chunks to verify byte queue reassembly
      const initPkt = buildServerInit(4, 4, "Test");
      ws.triggerMessage(initPkt.subarray(0, 9));
      ws.triggerMessage(initPkt.subarray(9));
      await flushMicrotasks();

      assert.equal(canvas.width, 4);
      assert.equal(canvas.height, 4);
      assert.deepEqual(resizes[0], [4, 4]);
      assert.equal(states.at(-1), "connected");

      // Client sent SetPixelFormat, SetEncodings, initial non-incremental FramebufferUpdateRequest
      const postInitSent = ws.sent.splice(0);
      assert.ok(postInitSent.some((m) => m[0] === 0), "Expected SetPixelFormat");
      assert.ok(postInitSent.some((m) => m[0] === 2), "Expected SetEncodings");
      assert.ok(postInitSent.some((m) => m[0] === 3 && m[1] === 0), "Expected initial non-incremental FBU request");

      // FramebufferUpdate with 2 rectangles: Raw (2x2 at 0,0) + CopyRect (2x2 from 0,0 to 2,2)
      const rawPixels = new Uint8Array(2 * 2 * 4);
      for (let i = 0; i < 4; i++) {
        rawPixels[i * 4] = 10 + i;
        rawPixels[i * 4 + 1] = 20 + i;
        rawPixels[i * 4 + 2] = 30 + i;
        rawPixels[i * 4 + 3] = 0; // padding byte -> alpha must be clamped to 255
      }
      const fbu1 = new Uint8Array(4 + 12 + rawPixels.length + 12 + 4);
      const dv1 = new DataView(fbu1.buffer);
      fbu1[0] = 0; // FramebufferUpdate
      dv1.setUint16(2, 2, false); // 2 rects
      // Rect 0: Raw
      dv1.setUint16(4, 0, false);
      dv1.setUint16(6, 0, false);
      dv1.setUint16(8, 2, false);
      dv1.setUint16(10, 2, false);
      dv1.setInt32(12, 0, false);
      fbu1.set(rawPixels, 16);
      // Rect 1: CopyRect
      const r1Off = 16 + rawPixels.length;
      dv1.setUint16(r1Off, 2, false);
      dv1.setUint16(r1Off + 2, 2, false);
      dv1.setUint16(r1Off + 4, 2, false);
      dv1.setUint16(r1Off + 6, 2, false);
      dv1.setInt32(r1Off + 8, 1, false);
      dv1.setUint16(r1Off + 12, 0, false);
      dv1.setUint16(r1Off + 14, 0, false);
      ws.triggerMessage(fbu1);
      await flushMicrotasks();

      assert.equal(ops[0].type, "putImageData");
      assert.equal(ops[0].data[0], 10);
      assert.equal(ops[0].data[3], 255);
      assert.equal(ops[1].type, "drawImage");
      assert.equal(ops[1].dx, 2);

      // Next FramebufferUpdate: Zlib encoding (6) with 2 sequential Z_SYNC_FLUSH rectangles
      const deflater = zlib.createDeflate();
      const deflateSyncFlush = (input) =>
        new Promise((resolve, reject) => {
          const chunks = [];
          const onData = (c) => chunks.push(c);
          deflater.on("data", onData);
          deflater.once("error", reject);
          deflater.write(input);
          deflater.flush(zlib.constants.Z_SYNC_FLUSH, () => {
            deflater.off("data", onData);
            resolve(Buffer.concat(chunks));
          });
        });

      const zRaw1 = new Uint8Array([99, 100, 101, 0]); // 1x1 pixel
      const zComp1 = await deflateSyncFlush(zRaw1);
      const zRaw2 = new Uint8Array([200, 201, 202, 0]); // 1x1 pixel
      const zComp2 = await deflateSyncFlush(zRaw2);

      const fbuZ = new Uint8Array(4 + (12 + 4 + zComp1.length) + (12 + 4 + zComp2.length));
      const dvZ = new DataView(fbuZ.buffer);
      fbuZ[0] = 0;
      dvZ.setUint16(2, 2, false);
      let off = 4;
      for (const [rx, ry, zc] of [
        [1, 0, zComp1],
        [2, 0, zComp2],
      ]) {
        dvZ.setUint16(off, rx, false);
        dvZ.setUint16(off + 2, ry, false);
        dvZ.setUint16(off + 4, 1, false);
        dvZ.setUint16(off + 6, 1, false);
        dvZ.setInt32(off + 8, 6, false);
        dvZ.setUint32(off + 12, zc.length, false);
        fbuZ.set(zc, off + 16);
        off += 16 + zc.length;
      }
      ws.triggerMessage(fbuZ);
      await waitForCondition(() => ops.filter((o) => o.type === "putImageData").length === 3);

      const putOps = ops.filter((o) => o.type === "putImageData");
      assert.equal(putOps.length, 3);
      assert.equal(putOps[1].x, 1);
      assert.equal(putOps[1].data[0], 99);
      assert.equal(putOps[1].data[3], 255);
      assert.equal(putOps[2].x, 2);
      assert.equal(putOps[2].data[0], 200);

      // DesktopSize (-223) + ExtendedDesktopSize (-308)
      const fbuResize = new Uint8Array(4 + 12);
      const dvR = new DataView(fbuResize.buffer);
      fbuResize[0] = 0;
      dvR.setUint16(2, 1, false);
      dvR.setUint16(8, 800, false);
      dvR.setUint16(10, 600, false);
      dvR.setInt32(12, -223, false);
      ws.triggerMessage(fbuResize);
      await waitForCondition(() => canvas.width === 800 && canvas.height === 600);
      assert.equal(canvas.width, 800);
      assert.equal(canvas.height, 600);
      assert.deepEqual(resizes.at(-1), [800, 600]);

      const fbuExtResize = new Uint8Array(4 + 12 + 4 + 16);
      const dvER = new DataView(fbuExtResize.buffer);
      fbuExtResize[0] = 0;
      dvER.setUint16(2, 1, false);
      dvER.setUint16(8, 1280, false);
      dvER.setUint16(10, 800, false);
      dvER.setInt32(12, -308, false);
      fbuExtResize[16] = 1; // 1 screen struct
      ws.triggerMessage(fbuExtResize);
      await waitForCondition(() => canvas.width === 1280 && canvas.height === 800);
      assert.equal(canvas.width, 1280);
      assert.equal(canvas.height, 800);

      // Pause/Resume requests full non-incremental FBU
      ws.sent.length = 0;
      client.setPaused(true);
      client.setPaused(false);
      assert.ok(ws.sent.some((m) => m[0] === 3 && m[1] === 0), "Unpausing must request full FBU");

      // Clipboard CutText
      ws.sent.length = 0;
      client.sendClientCutText("abc");
      assert.equal(ws.sent.length, 1);
      assert.equal(ws.sent[0][0], 6);
      assert.equal(new DataView(ws.sent[0].buffer).getUint32(4, false), 3);
      assert.equal(new TextDecoder().decode(ws.sent[0].subarray(8)), "abc");

      // Keysym mapping including Cyrillic + Ctrl-Russian fallback
      assert.equal(domEventToKeysym({ key: "Enter", code: "Enter" }), 0xff0d);
      assert.equal(domEventToKeysym({ key: "ArrowLeft", code: "ArrowLeft" }), 0xff51);
      assert.equal(domEventToKeysym({ key: "A", code: "KeyA" }), 0x41);
      assert.equal(domEventToKeysym({ key: "я", code: "KeyZ" }), 0x01000000 | "я".codePointAt(0));
      assert.equal(
        domEventToKeysym({ key: "с", code: "KeyC", ctrlKey: true, altKey: false }),
        "c".codePointAt(0)
      );

      // Disconnect mid-stream after Zlib frames must NOT throw or reject with Z_BUF_ERROR
      client.disconnect();
      await flushMicrotasks(8);
      assert.deepEqual(errors, []);
      assert.deepEqual(unhandled, []);
      deflater.destroy();
    } finally {
      process.off("unhandledRejection", onUnhandled);
      globalThis.WebSocket = origWS;
    }
  });

  it("isPureLatin1 and typeUnicodeText encode Unicode X11 keysyms and CRLF/Tab cleanly", async () => {
    const { VncClient, isPureLatin1 } = await import("../web/modules/vnc_client.js");
    assert.equal(isPureLatin1("Hello, world! \xFF\n\t"), true);
    assert.equal(isPureLatin1("Привет"), false);
    assert.equal(isPureLatin1("abc€"), false);

    const { FakeWebSocket, instances } = makeFakeWebSocketClass();
    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWebSocket;
    try {
      const { canvas } = makeTestCanvas();
      const client = new VncClient(canvas, { readOnly: false });
      client.connect("ws://127.0.0.1:9999/api/browser/ws?ticket=uni");
      const ws = instances[0];
      ws.triggerOpen();
      ws.triggerMessage(new TextEncoder().encode("RFB 003.008\n"));
      await flushMicrotasks();
      ws.triggerMessage(new Uint8Array([1, 1]));
      await flushMicrotasks();
      ws.triggerMessage(new Uint8Array([0, 0, 0, 0]));
      await flushMicrotasks();
      ws.triggerMessage(buildServerInit(8, 8, "Unicode"));
      await flushMicrotasks();

      ws.sent.length = 0;
      client.typeUnicodeText("Aя\r\n\t");
      const keyEvents = ws.sent.filter((m) => m[0] === 4);
      assert.equal(keyEvents.length, 8);
      assert.deepEqual(
        keyEvents.map((m) => [m[1], new DataView(m.buffer).getUint32(4, false)]),
        [
          [1, 0x41],
          [0, 0x41],
          [1, 0x01000000 | "я".codePointAt(0)],
          [0, 0x01000000 | "я".codePointAt(0)],
          [1, 0xff0d],
          [0, 0xff0d],
          [1, 0xff09],
          [0, 0xff09],
        ]
      );
    } finally {
      globalThis.WebSocket = origWS;
    }
  });
});

describe("Embedded browser layout, state, and takeover banner (Task C7)", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(() => {
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("normalizes browser_enabled, browser_takeover, and active_tool in DEFAULT_STATE and store", () => {
    assert.equal(DEFAULT_STATE.session.browser_enabled, false);
    assert.equal(DEFAULT_STATE.session.browser_takeover, false);
    assert.equal(DEFAULT_STATE.session.active_tool, null);

    applyState({
      state_seq: 1,
      session: {
        status: "running",
        phase: "waiting_takeover",
        browser_enabled: true,
        browser_takeover: true,
        active_tool: { name: "browser_navigate", target: "https://example.com" },
        flags: {},
      },
    });
    assert.equal(store.state.session.browser_enabled, true);
    assert.equal(store.state.session.browser_takeover, true);
    assert.equal(store.state.session.active_tool.name, "browser_navigate");
  });

  it("renderHeader and renderPhaseBanner surface waiting_takeover and hide #phase-return-browser-btn when idle", () => {
    store.state.session.status = "running";
    store.state.session.phase = "waiting_takeover";
    store.state.session.browser_enabled = true;
    store.state.session.browser_takeover = true;

    renderHeader();
    renderPhaseBanner();
    renderComposer();

    assert.equal(els.headerPhasePill.hidden, false);
    assert.equal(els.headerPhasePill.classList.contains("phase-waiting"), true);
    assert.equal(els.toggleBrowserBtn.classList.contains("is-takeover"), true);
    assert.equal(els.phaseBanner.hidden, false);
    assert.equal(els.phaseBanner.classList.contains("phase-waiting"), true);
    assert.match(els.phaseBannerTitle.textContent, /Пауза: браузер у пользователя/);
    assert.match(els.composerInput.placeholder, /Пауза: браузер у пользователя/);
    assert.equal(els.cancelTurnBtn.hidden, false);
    assert.equal(els.phaseReturnBrowserBtn.hidden, false);

    // Transition back to idle: must clear both banner and #phase-return-browser-btn
    store.state.session.phase = "idle";
    store.state.session.browser_takeover = false;
    renderHeader();
    renderPhaseBanner();
    assert.equal(els.phaseBanner.hidden, true);
    assert.equal(els.phaseReturnBrowserBtn.hidden, true);
    assert.equal(els.toggleBrowserBtn.classList.contains("is-takeover"), false);
    assert.equal(els.cancelTurnBtn.hidden, true);
  });

  it("syncBackgroundInertness marks #browser-pane inert when mobile sidebar is open", () => {
    const origMatchMedia = domEnv.win.matchMedia;
    domEnv.win.matchMedia = () => ({ matches: true, addEventListener() {} });
    try {
      initSidebarResponsiveness();
      openMobileSidebar();
      assert.equal(els.topbar.inert, true);
      assert.equal(els.mainPane.inert, true);
      assert.equal(els.browserPane.inert, true);

      closeMobileSidebar({ restoreFocus: false });
      assert.equal(els.browserPane.inert, false);
    } finally {
      domEnv.win.matchMedia = origMatchMedia;
      initSidebarResponsiveness();
    }
  });
});

describe("Browser pane integration, canvas key guards, takeover, and WS lifecycle (Task C8)", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(async () => {
    try {
      const mod = await import("../web/modules/browser_pane.js");
      mod.resetBrowserPaneForTest();
    } catch {
      // Module may not exist during TDD Red phase
    }
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("limits the pane to the available grid width during drag, keyboard resize and window resize", async () => {
    const { initBrowserPane, openBrowserPane } = await import("../web/modules/browser_pane.js");
    const { win } = domEnv;
    win.innerWidth = 1440;
    initBrowserPane();
    await openBrowserPane();
    const splitter = els.browserSplitter;
    const width = () => els.appShell.style.getPropertyValue("--browser-pane-width");
    assert.equal(splitter.getAttribute("aria-valuenow"), "480");
    splitter.dispatchEvent({ type: "pointerdown", pointerId: 1 });
    splitter.dispatchEvent({ type: "pointermove", clientX: 100, pointerId: 1 });
    splitter.dispatchEvent({ type: "pointerup", pointerId: 1 });
    for (const [viewport, limit] of [[1440, 724], [1280, 564], [1201, 485]]) {
      win.innerWidth = viewport;
      win.dispatchEvent({ type: "resize" });
      assert.equal(width(), `${limit}px`);
      splitter.dispatchEvent({ type: "keydown", key: "ArrowLeft" });
      assert.equal(width(), `${limit}px`);
      assert.equal(splitter.getAttribute("aria-valuemax"), String(limit));
      assert.equal(splitter.getAttribute("aria-valuenow"), String(limit));
    }
    splitter.dispatchEvent({ type: "keydown", key: "ArrowRight" });
    assert.equal(width(), "453px");
    splitter.dispatchEvent({ type: "keydown", key: "Home" });
    assert.equal(width(), "");
    assert.equal(splitter.getAttribute("aria-valuenow"), "480");
    const grid = domEnv.doc.createElement("div");
    grid.className = "workspace-grid";
    grid.clientWidth = 1280;
    els.appShell.append(grid);
    grid.append(els.browserPane);
    win.innerWidth = 1440;
    win.getComputedStyle = () => ({ columnGap: "8px" });
    win.dispatchEvent({ type: "resize" });
    assert.equal(splitter.getAttribute("aria-valuemax"), "548");
  });

  it("exits CSS fullscreen without requesting native mode again and fits the resized grid", async () => {
    const { initBrowserPane, openBrowserPane } = await import("../web/modules/browser_pane.js");
    const { win } = domEnv;
    win.innerWidth = 1440;
    initBrowserPane();
    await openBrowserPane();
    els.browserSplitter.dispatchEvent({ type: "keydown", key: "ArrowLeft" });
    let attempts = 0;
    els.browserPane.requestFullscreen = async () => {
      attempts++;
      throw new Error("unavailable");
    };
    els.browserFullscreenBtn.click();
    await flushMicrotasks();
    assert.equal(els.browserFullscreenBtn.getAttribute("aria-pressed"), "true");
    win.innerWidth = 1201;
    win.dispatchEvent({ type: "resize" });
    els.browserFullscreenBtn.click();
    await flushMicrotasks();
    assert.equal(attempts, 1);
    assert.equal(els.browserFullscreenBtn.getAttribute("aria-pressed"), "false");
    assert.equal(els.appShell.style.getPropertyValue("--browser-pane-width"), "485px");
  });

  it("keeps keyboard focus in the browser overlay only while it is the top dialog", async () => {
    const { initBrowserPane, openBrowserPane } = await import("../web/modules/browser_pane.js");
    let updateMedia;
    const overlay = { matches: true, addEventListener(_, fn) { updateMedia = fn; } };
    const mobile = { matches: true };
    domEnv.win.matchMedia = (q) => q.includes("1200") ? overlay : mobile;
    const originalStyle = domEnv.win.getComputedStyle;
    domEnv.win.getComputedStyle = (el) =>
      el === els.browserSplitter && overlay.matches ? { display: "none" } : originalStyle(el);
    initSidebarResponsiveness();
    initBrowserPane();
    els.toggleBrowserBtn.focus();
    await openBrowserPane({ userInitiated: true });
    assert.equal(els.browserPane.contains(domEnv.doc.activeElement), true);
    const tab = (shiftKey = false) => {
      let blocked = false;
      handleOverlayFocusTrap({ key: "Tab", shiftKey, preventDefault() { blocked = true; } });
      return blocked;
    };
    assert.equal(els.browserCanvas.tabIndex, -1);
    els.browserCloseBtn.focus();
    assert.equal(tab(), true);
    assert.equal(domEnv.doc.activeElement, els.browserScaleBtn);
    assert.equal(tab(true), true);
    assert.equal(domEnv.doc.activeElement, els.browserCloseBtn);
    openMobileSidebar();
    assert.equal(els.sidebar.contains(domEnv.doc.activeElement), true);
    assert.equal(els.browserPane.inert, true);
    closeMobileSidebar();
    assert.equal(domEnv.doc.activeElement, els.browserCloseBtn);
    openModal(els.scopeModal);
    syncBackgroundInertness();
    assert.equal(domEnv.doc.activeElement, els.scopeEditorTextarea);
    closeModal(els.scopeModal);
    assert.equal(domEnv.doc.activeElement, els.browserCloseBtn);
    mobile.matches = false;
    overlay.matches = false;
    updateMedia();
    assert.equal(tab(), false);
    els.toggleBrowserBtn.focus();
    overlay.matches = true;
    updateMedia();
    assert.equal(domEnv.doc.activeElement, els.browserCloseBtn);
    els.browserCloseBtn.click();
    assert.equal(domEnv.doc.activeElement, els.toggleBrowserBtn);
    await openBrowserPane({ userInitiated: true });
    handleGlobalKeydown({ key: "Escape", target: domEnv.doc.activeElement, preventDefault() {} });
    assert.equal(domEnv.doc.activeElement, els.toggleBrowserBtn);
  });

  it("keeps the confirmed pane state and gives a single generic error on a failed switch", async (t) => {
    const { initBrowserPane, toggleBrowserTakeover } = await import("../web/modules/browser_pane.js");
    t.mock.method(globalThis, "setTimeout", () => 0);
    els.toastAssertive = domEnv.doc.createElement("div");
    initBrowserPane();
    store.state.session.status = "running";
    store.state.session.browser_enabled = true;
    setMemoryAuthToken("test");
    globalThis.fetch = async () => Response.json({ error: "technical details" }, { status: 500 });
    await toggleBrowserTakeover(true);
    assert.equal(els.browserTakeoverBtn.getAttribute("aria-pressed"), "false");
    assert.equal(els.browserTakeoverBtn.disabled, false);
    assert.equal(els.toastAssertive.children.length, 1);
    assert.match(els.toastAssertive.textContent, /Не удалось/);
    assert.doesNotMatch(els.toastAssertive.textContent, /technical details/);
  });

  it("isBrowserViewportTarget detects #browser-canvas and handleGlobalKeydown skips y/n/Escape when canvas is focused", async () => {
    const { isBrowserViewportTarget } = await import("../web/modules/utils.js");
    assert.equal(typeof isBrowserViewportTarget, "function");
    assert.equal(isBrowserViewportTarget(els.browserCanvas), true);
    assert.equal(isBrowserViewportTarget(domEnv.doc.body), false);
    assert.equal(isBrowserViewportTarget(els.composerInput), false);

    const submitted = [];
    setMemoryAuthToken("tok-apr");
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-gd" }), { status: 200 });
      }
      if (url === "/api/chat/approve") {
        submitted.push(JSON.parse(init.body || "{}"));
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.session.status = "running";
    store.state.session.phase = "waiting_approval";
    store.state.pending_approval = { id: "apr-vnc-guard", tool: "bash", args: { cmd: "id" } };
    store.approvalAppearedAt = Date.now() - 5000;

    // Pressing y, n, Cyrillic н/т, or Escape while #browser-canvas is focused must NOT resolve approval
    for (const key of ["y", "n", "н", "т", "Escape"]) {
      handleGlobalKeydown({
        key,
        target: els.browserCanvas,
        preventDefault() {},
      });
    }
    await flushMicrotasks();
    assert.equal(submitted.length, 0);

    // Same key on document.body still resolves approval
    handleGlobalKeydown({
      key: "y",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await flushMicrotasks();
    assert.equal(submitted.length, 1);
    assert.deepEqual(submitted[0], { id: "apr-vnc-guard", allow: true });
  });

  it("browser_pane connects via single-use ticket (no token in WS URL), enforces takeover/modal/privacy/focus/auth/pagehide guards", async () => {
    const {
      initBrowserPane,
      renderBrowserPane,
      closeBrowserPane,
      toggleBrowserPane,
      toggleBrowserTakeover,
      setBrowserMasked,
      handleBrowserAuthFailure,
      handleBrowserPageHide,
    } = await import("../web/modules/browser_pane.js");

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const wsInstances = [];
    class FakeWS {
      static OPEN = 1;
      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = 1;
        this.sent = [];
        this.closed = false;
        wsInstances.push(this);
        queueMicrotask(() => this.onopen?.({}));
      }
      send(data) {
        this.sent.push(new Uint8Array(data));
      }
      close() {
        if (this.closed) return;
        this.closed = true;
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "closed" });
      }
    }
    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWS;

    const apiCalls = [];
    setMemoryAuthToken("secret-session-tok");
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      apiCalls.push({ url, body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-bp" }), { status: 200 });
      }
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-1", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        return new Response(
          JSON.stringify({
            state_seq: 99,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    try {
      initBrowserPane();

      // 1) Stopped/seccomp session: opening pane shows offline overlay and does NOT request ws-ticket
      store.state.session.status = "running";
      store.state.session.browser_enabled = false;
      await toggleBrowserPane();
      assert.equal(els.browserPane.hidden, false);
      assert.equal(els.appShell.classList.contains("browser-open"), true);
      assert.equal(els.browserOfflineOverlay.hidden, false);
      assert.equal(apiCalls.filter((c) => c.url === "/api/browser/ws-ticket").length, 0);

      // 2) Enable browser: requests single-use ticket and connects WS without auth token in URL
      store.state.session.browser_enabled = true;
      await renderBrowserPane();
      await flushMicrotasks();
      assert.equal(apiCalls.filter((c) => c.url === "/api/browser/ws-ticket").length, 1);
      assert.equal(wsInstances.length, 1);
      assert.match(wsInstances[0].url, /\/api\/browser\/ws\?ticket=ws-tick-1$/);
      assert.equal(wsInstances[0].url.includes("secret-session-tok"), false);

      // Drive RFB handshake to connected (800x600 canvas)
      const ws = wsInstances[0];
      ws.onmessage?.({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([1, 1]).buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([0, 0, 0, 0]).buffer });
      await flushMicrotasks();
      const si = new Uint8Array(24);
      const dv = new DataView(si.buffer);
      dv.setUint16(0, 800, false);
      dv.setUint16(2, 600, false);
      si[4] = 32; si[5] = 24; si[7] = 1;
      dv.setUint16(8, 255, false); dv.setUint16(10, 255, false); dv.setUint16(12, 255, false);
      ws.onmessage?.({ data: si.buffer });
      await flushMicrotasks();

      assert.equal(els.browserOfflineOverlay.hidden, true);
      assert.equal(els.browserPaneResolution.textContent, "800×600");

      // 3) Read-only observation mode ignores keyboard/pointer events on canvas AND does not steal focus on mousedown
      ws.sent.length = 0;
      els.composerInput.focus();
      els.browserCanvas.dispatchEvent({
        type: "mousedown",
        button: 0,
        clientX: 200,
        clientY: 150,
        preventDefault() {},
        stopPropagation() {},
      });
      assert.equal(domEnv.doc.activeElement, els.composerInput);
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "a", code: "KeyA", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);

      // 4) Toggle takeover -> enables keyboard/pointer input forwarding with scaled coordinates & focuses canvas on mousedown
      await toggleBrowserTakeover(true);
      assert.equal(store.state.session.browser_takeover, true);
      assert.equal(els.browserTakeoverBtn.getAttribute("aria-pressed"), "true");

      els.browserCanvas.getBoundingClientRect = () => ({ left: 100, top: 50, width: 400, height: 300 });
      let preventCalled = false;
      els.browserCanvas.dispatchEvent({
        type: "mousedown",
        button: 0,
        clientX: 300,
        clientY: 200,
        preventDefault() { preventCalled = true; },
        stopPropagation() {},
      });
      assert.equal(preventCalled, true);
      assert.equal(domEnv.doc.activeElement, els.browserCanvas);
      const ptrPkt = ws.sent.find((b) => b[0] === 5);
      assert.ok(ptrPkt, "Expected RFB PointerEvent");
      const pdv = new DataView(ptrPkt.buffer);
      assert.equal(pdv.getUint16(2, false), 400); // half of 800
      assert.equal(pdv.getUint16(4, false), 300); // half of 600

      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "Shift", code: "ShiftLeft", location: 1, preventDefault() {}, stopPropagation() {} });
      assert.ok(ws.sent.some((b) => b[0] === 4 && b[1] === 1));

      // Modal gating: opening logsModal suppresses canvas input
      ws.sent.length = 0;
      els.logsModal.hidden = false;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "x", code: "KeyX", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);
      els.logsModal.hidden = true;

      // Blur releases held Shift key
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "blur" });
      assert.ok(ws.sent.some((b) => b[0] === 4 && b[1] === 0));

      // Privacy mask shows overlay and pauses stream
      setBrowserMasked(true);
      assert.equal(els.browserPrivacyOverlay.hidden, false);
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "z", code: "KeyZ", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);
      setBrowserMasked(false);
      assert.equal(els.browserPrivacyOverlay.hidden, true);

      // Ctrl+Shift+Escape releases focus cleanly
      els.browserCanvas.focus();
      els.browserCanvas.dispatchEvent({
        type: "keydown",
        key: "Escape",
        code: "Escape",
        ctrlKey: true,
        shiftKey: true,
        preventDefault() {},
        stopPropagation() {},
      });
      assert.notEqual(domEnv.doc.activeElement, els.browserCanvas);

      handleBrowserPageHide();
      assert.equal(ws.closed, true);

      // Auth failure disconnects and prevents reconnect even when toggle/open is triggered
      handleBrowserAuthFailure();
      els.browserPane.hidden = true;
      store.browserPaneOpen = false;
      await toggleBrowserPane();
      assert.equal(wsInstances.length, 1);
    } finally {
      globalThis.WebSocket = origWS;
    }
  });

  it("closeBrowserPane during waiting_takeover releases takeover, prevents snap-reopen, and resets dismissal on phase change (P0)", async () => {
    const {
      initBrowserPane,
      renderBrowserPane,
      closeBrowserPane,
      toggleBrowserTakeover,
    } = await import("../web/modules/browser_pane.js");

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = class {
      constructor() {
        this.readyState = 1;
      }
      send() {}
      close() {}
    };
    const takeoverPosts = [];
    setMemoryAuthToken("tok-close-takeover");
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-close" }), { status: 200 });
      }
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-close", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        takeoverPosts.push(body);
        return new Response(
          JSON.stringify({
            state_seq: 101 + takeoverPosts.length,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    try {
      initBrowserPane();
      store.state.session.status = "running";
      store.state.session.browser_enabled = true;
      store.state.session.phase = "running_tool";
      await toggleBrowserTakeover(true);
      await renderBrowserPane();
      assert.equal(store.browserPaneOpen, true);
      assert.equal(store.state.session.browser_takeover, true);

      closeBrowserPane({ userInitiated: true });
      assert.equal(store.browserPaneOpen, false);
      // Immediate re-render while server response is still in flight / waiting_takeover must NOT snap-reopen
      await renderBrowserPane();
      assert.equal(store.browserPaneOpen, false);
      await flushMicrotasks();
      assert.equal(takeoverPosts.some((b) => b?.enabled === false), true);
      assert.equal(store.state.session.browser_takeover, false);

      // Leaving waiting_takeover resets dismissal so a subsequent waiting_takeover auto-opens again
      store.state.session.phase = "running_tool";
      await renderBrowserPane();
      store.state.session.phase = "waiting_takeover";
      await renderBrowserPane();
      assert.equal(store.browserPaneOpen, true);
    } finally {
      globalThis.WebSocket = origWS;
    }
  });

  it("closeBrowserPane queues takeover release when inFlight.browserTakeover is true and cancels queue if pane reopens", async () => {
    const {
      initBrowserPane,
      openBrowserPane,
      closeBrowserPane,
      toggleBrowserTakeover,
    } = await import("../web/modules/browser_pane.js");

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = class {
      constructor() {
        this.readyState = 1;
      }
      send() {}
      close() {}
    };

    const takeoverPosts = [];
    let stateSeq = 200;
    let releaseEnableGate = null;
    setMemoryAuthToken("tok-inflight-takeover");
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-inflight" }), { status: 200 });
      }
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-inflight", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        takeoverPosts.push(body);
        if (body?.enabled && takeoverPosts.length === 1) {
          await new Promise((resolve) => {
            releaseEnableGate = resolve;
          });
        }
        stateSeq += 1;
        return new Response(
          JSON.stringify({
            state_seq: stateSeq,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    try {
      initBrowserPane();
      store.state.session.status = "running";
      store.state.session.browser_enabled = true;
      store.state.session.phase = "running_tool";

      // 1. Start enabling takeover -> close pane while in flight -> release { enabled: false } is queued cleanly
      const enablePromise = toggleBrowserTakeover(true);
      await flushMicrotasks();
      assert.equal(store.inFlight.browserTakeover, true);
      closeBrowserPane({ userInitiated: true });
      assert.equal(store.browserPaneOpen, false);

      releaseEnableGate();
      await enablePromise;
      await flushMicrotasks();

      assert.deepEqual(
        takeoverPosts.map((b) => Boolean(b?.enabled)),
        [true, false]
      );
      assert.equal(store.browserPaneOpen, false);
      assert.equal(store.state.session.browser_takeover, false);
      assert.equal(store.inFlight.browserTakeover, false);

      // 2. If user closes while enable is in-flight, then reopens before enable finishes, queued release is cancelled
      takeoverPosts.length = 0;
      releaseEnableGate = null;
      const enableAgain = toggleBrowserTakeover(true);
      await flushMicrotasks();
      closeBrowserPane({ userInitiated: true });
      assert.equal(store.browserPaneOpen, false);
      await openBrowserPane({ userInitiated: true });
      assert.equal(store.browserPaneOpen, true);

      releaseEnableGate();
      await enableAgain;
      await flushMicrotasks();

      assert.deepEqual(
        takeoverPosts.map((b) => Boolean(b?.enabled)),
        [true]
      );
      assert.equal(store.browserPaneOpen, true);
      assert.equal(store.state.session.browser_takeover, true);
    } finally {
      globalThis.WebSocket = origWS;
    }
  });

  it("supports Wave 2 VNC UX: paste popover (Latin-1 vs Cyrillic), clipboard gate, snapshot, splitter, scale/fullscreen, wheel, mobile Escape, and capped reconnect", async () => {
    const {
      initBrowserPane,
      openBrowserPane,
      renderBrowserPane,
      toggleBrowserTakeover,
    } = await import("../web/modules/browser_pane.js");

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const wsInstances = [];
    class FakeWS {
      static OPEN = 1;
      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = 1;
        this.sent = [];
        this.closed = false;
        wsInstances.push(this);
        queueMicrotask(() => this.onopen?.({}));
      }
      send(data) {
        this.sent.push(new Uint8Array(data));
      }
      close() {
        if (this.closed) return;
        this.closed = true;
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "closed" });
      }
    }

    const origWS = globalThis.WebSocket;
    const origClipboard = domEnv.win.navigator?.clipboard;
    const origMatchMedia = domEnv.win.matchMedia;
    const origInnerWidth = domEnv.win.innerWidth;
    const origSetTimeout = globalThis.setTimeout;
    const clipboardWrites = [];
    let failTicketCount = 0;

    globalThis.WebSocket = FakeWS;
    Object.defineProperty(globalThis.navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text) => {
          clipboardWrites.push(text);
        },
      },
    });
    domEnv.win.innerWidth = 1440;
    setMemoryAuthToken("tok-vnc-wave2");

    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-w2" }), { status: 200 });
      }
      if (url === "/api/browser/ws-ticket") {
        if (failTicketCount > 0) {
          failTicketCount -= 1;
          return new Response(JSON.stringify({ error: "VNC unavailable" }), { status: 503 });
        }
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-w2", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        return new Response(
          JSON.stringify({
            state_seq: 301,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    try {
      initBrowserPane();
      assert.equal(els.appShell.style.getPropertyValue("--topbar-height"), "64px");

      store.state.session.status = "running";
      store.state.session.browser_enabled = true;
      store.state.session.phase = "running_tool";
      await openBrowserPane({ userInitiated: true });
      await origSetTimeout.call(globalThis, () => {}, 0);
      await flushMicrotasks();

      const ws = wsInstances[0];
      ws.onmessage?.({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([1, 1]).buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([0, 0, 0, 0]).buffer });
      await flushMicrotasks();
      const si = new Uint8Array(24);
      const dv = new DataView(si.buffer);
      dv.setUint16(0, 800, false);
      dv.setUint16(2, 600, false);
      si[4] = 32; si[5] = 24; si[7] = 1;
      dv.setUint16(8, 255, false); dv.setUint16(10, 255, false); dv.setUint16(12, 255, false);
      ws.onmessage?.({ data: si.buffer });
      await flushMicrotasks();

      await toggleBrowserTakeover(true);
      assert.equal(els.browserPasteBtn.disabled, false);

      // 1) Paste popover: Cyrillic types Unicode KeyEvents via Ctrl+Enter; Latin-1 sends ClientCutText
      els.browserPasteBtn.click();
      assert.equal(els.browserPastePopover.hidden, false);
      assert.equal(els.browserPasteBtn.getAttribute("aria-expanded"), "true");

      ws.sent.length = 0;
      els.browserPasteInput.value = "П";
      els.browserPasteInput.dispatchEvent({
        type: "keydown",
        key: "Enter",
        ctrlKey: true,
        preventDefault() {},
      });
      const expectedCyr = 0x01000000 | "П".codePointAt(0);
      assert.equal(ws.sent.filter((m) => m[0] === 4).length, 2);
      assert.equal(new DataView(ws.sent[0].buffer).getUint32(4, false), expectedCyr);
      assert.equal(els.browserPastePopover.hidden, true);

      ws.sent.length = 0;
      els.browserPasteBtn.click();
      els.browserPasteInput.value = "hello";
      els.browserPasteSendBtn.click();
      // "Ввести текст" types characters uniformly as KeyEvents regardless of Latin-1 vs Unicode
      assert.equal(ws.sent.filter((m) => m[0] === 4).length, 10);
      assert.equal(els.browserPastePopover.hidden, true);

      ws.sent.length = 0;
      els.browserPasteBtn.click();
      els.browserPasteInput.value = "hello";
      els.browserPasteClipboardBtn.click();
      const cutMsg = ws.sent.find((m) => m[0] === 6);
      assert.ok(cutMsg);
      assert.equal(new TextDecoder().decode(cutMsg.subarray(8)), "hello");

      // Escape closes open paste popover and restores focus to canvas in takeover
      els.browserPasteBtn.click();
      assert.equal(els.browserPastePopover.hidden, false);
      handleGlobalKeydown({ key: "Escape", target: els.browserPasteInput, preventDefault() {} });
      assert.equal(els.browserPastePopover.hidden, true);
      assert.equal(domEnv.doc.activeElement, els.browserCanvas);

      // 2) ServerCutText never auto-writes navigator.clipboard; requires explicit button click
      const remoteBytes = new TextEncoder().encode("tok42");
      const cutPkt = new Uint8Array(8 + remoteBytes.length);
      cutPkt[0] = 3;
      new DataView(cutPkt.buffer).setUint32(4, remoteBytes.length, false);
      cutPkt.set(remoteBytes, 8);
      ws.onmessage?.({ data: cutPkt.buffer });
      await flushMicrotasks();
      assert.equal(clipboardWrites.length, 0);
      assert.equal(els.browserCopyRemoteBtn.hidden, false);
      els.browserCopyRemoteBtn.click();
      await flushMicrotasks();
      assert.deepEqual(clipboardWrites, ["tok42"]);

      // Fallback keeps focus and only announces a copy after a successful write.
      els.toastPolite = domEnv.doc.createElement("div");
      els.toastAssertive = domEnv.doc.createElement("div");
      els.browserCopyRemoteBtn.focus();
      const createElement = domEnv.doc.createElement.bind(domEnv.doc);
      domEnv.doc.createElement = (tag) => {
        const el = createElement(tag);
        if (tag === "textarea") el.select = () => el.focus();
        return el;
      };
      Object.defineProperty(navigator, "clipboard", { configurable: true, value: null });
      domEnv.doc.execCommand = (cmd) => cmd === "copy" && domEnv.doc.activeElement.value === "tok42";
      globalThis.setTimeout = (fn, delay, ...args) =>
        delay === 5200 ? 0 : origSetTimeout(fn, delay, ...args);
      els.browserCopyRemoteBtn.click();
      await flushMicrotasks();
      assert.equal(els.toastPolite.children.length, 1);
      assert.equal(els.toastAssertive.children.length, 0);
      assert.equal(domEnv.doc.activeElement, els.browserCopyRemoteBtn);
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: async () => { throw new Error("denied"); } },
      });
      domEnv.doc.execCommand = () => false;
      els.browserCopyRemoteBtn.click();
      await flushMicrotasks();
      assert.equal(els.toastPolite.children.length, 1);
      assert.equal(els.toastAssertive.children.length, 1);
      assert.doesNotMatch(els.toastAssertive.textContent + els.toastPolite.textContent, /tok42|denied/);
      assert.equal(domEnv.doc.activeElement, els.browserCopyRemoteBtn);
      assert.equal(domEnv.doc.querySelector(".sr-only-copy"), null);
      domEnv.doc.createElement = createElement;
      globalThis.setTimeout = origSetTimeout;

      // 3) Snapshot to chat attaches PNG to store.composerFiles
      els.browserSnapshotBtn.click();
      assert.equal(store.composerFiles.length, 1);
      assert.equal(store.composerFiles[0].ext, "png");
      assert.equal(store.composerFiles[0].size, 4);
      assert.match(store.composerFiles[0].name, /^browser-.*\.png$/);

      // 4) Splitter keyboard & mouse drag + window drag release outside canvas
      els.browserSplitter.dispatchEvent({ type: "keydown", key: "ArrowLeft", preventDefault() {} });
      assert.equal(els.appShell.style.getPropertyValue("--browser-pane-width"), "512px");
      els.browserSplitter.dispatchEvent({ type: "keydown", key: "Home", preventDefault() {} });
      assert.equal(els.appShell.style.getPropertyValue("--browser-pane-width"), "");

      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({
        type: "mousedown",
        button: 0,
        clientX: 100,
        clientY: 75,
        preventDefault() {},
        stopPropagation() {},
      });
      domEnv.win.dispatchEvent({
        type: "mousemove",
        clientX: 200,
        clientY: 150,
        target: domEnv.doc.body,
      });
      domEnv.win.dispatchEvent({
        type: "mouseup",
        button: 0,
        clientX: 200,
        clientY: 150,
        target: domEnv.doc.body,
      });
      const ptrMsgs = ws.sent.filter((m) => m[0] === 5);
      assert.equal(ptrMsgs.length, 3);
      assert.equal(ptrMsgs[0][1], 1);
      assert.equal(ptrMsgs[1][1], 1);
      assert.equal(ptrMsgs[2][1], 0);

      // 5) Scale 1:1 toggle & fullscreen fallback/fullscreenchange
      els.browserScaleBtn.click();
      assert.equal(store.browserNativeScale, true);
      assert.equal(els.browserPane.classList.contains("is-native-scale"), true);
      assert.equal(els.browserScaleBtn.getAttribute("aria-pressed"), "true");

      els.browserFullscreenBtn.click();
      await waitForCondition(() => els.browserPane.classList.contains("is-fullscreen"));
      assert.equal(els.browserPane.classList.contains("is-fullscreen"), true);
      assert.equal(els.browserFullscreenBtn.getAttribute("aria-pressed"), "true");

      // 6) Proportional wheel sends multiple steps and schedules release
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({
        type: "wheel",
        deltaMode: 0,
        deltaY: 120,
        deltaX: 0,
        clientX: 200,
        clientY: 150,
        preventDefault() {},
      });
      await waitForCondition(() => ws.sent.filter((m) => m[0] === 5 && m[1] === 16).length >= 3 && ws.sent.at(-1)?.[1] === 0);
      const wheelPresses = ws.sent.filter((m) => m[0] === 5 && m[1] === 16);
      assert.equal(wheelPresses.length, 3);
      assert.equal(ws.sent.at(-1)[1], 0);

      // 7) Mobile <= 1200px overlay sets role="dialog", marks mainPane inert, and Escape closes when not in takeover
      domEnv.win.matchMedia = (q) => ({
        matches: q === "(max-width: 1200px)",
        addEventListener() {},
        removeEventListener() {},
      });
      initSidebarResponsiveness();
      assert.equal(isMobileBrowserOverlayOpen(), true);
      assert.equal(els.mainPane.inert, true);
      assert.equal(els.browserPane.getAttribute("role"), "dialog");
      assert.equal(els.browserPane.getAttribute("aria-modal"), "true");

      store.state.session.browser_takeover = false;
      store.state.session.phase = "running_tool";
      handleGlobalKeydown({ key: "Escape", target: domEnv.doc.body, preventDefault() {} });
      assert.equal(store.browserPaneOpen, false);
      assert.equal(els.mainPane.inert, false);

      // 8) Reconnect caps at MAX_AUTO_RECONNECT_ATTEMPTS (6) and shows manual reconnect button
      domEnv.win.matchMedia = origMatchMedia;
      initSidebarResponsiveness();
      failTicketCount = 7;
      const recordedDelays = [];
      const pendingTimers = [];
      globalThis.setTimeout = (fn, delay, ...rest) => {
        if (typeof delay === "number" && delay >= 800) {
          recordedDelays.push(delay);
          const id = 9000 + pendingTimers.length + 1;
          pendingTimers.push(fn);
          return id;
        }
        return origSetTimeout(fn, delay, ...rest);
      };
      await openBrowserPane({ userInitiated: true });
      await flushMicrotasks();
      while (pendingTimers.length > 0 && recordedDelays.length <= 10) {
        const fn = pendingTimers.shift();
        fn();
        await flushMicrotasks();
      }
      assert.deepEqual(recordedDelays, [800, 1600, 3200, 6400, 12800, 25000]);
      assert.equal(els.browserReconnectBtn.hidden, false);
      assert.match(els.browserOfflineTitle.textContent, /Не удалось переподключиться/);

      failTicketCount = 0;
      els.browserReconnectBtn.click();
      await waitForCondition(() => wsInstances.length === 2);
      assert.equal(wsInstances.length, 2);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.WebSocket = origWS;
      domEnv.win.matchMedia = origMatchMedia;
      domEnv.win.innerWidth = origInnerWidth;
      if (origClipboard === undefined) {
        delete globalThis.navigator.clipboard;
      } else {
        Object.defineProperty(globalThis.navigator, "clipboard", {
          configurable: true,
          value: origClipboard,
        });
      }
      initSidebarResponsiveness();
    }
  });

  it("snapshotBrowserToChat preserves attachment rejection toasts and rapid wheel events flush pending release before next press", async () => {
    const {
      initBrowserPane,
      openBrowserPane,
      toggleBrowserTakeover,
    } = await import("../web/modules/browser_pane.js");

    domEnv.registerEl("toast-polite", "div", domEnv.doc.body);
    domEnv.registerEl("toast-assertive", "div", domEnv.doc.body);
    refreshEls();

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const wsInstances = [];
    class FakeWS {
      static OPEN = 1;
      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = 1;
        this.sent = [];
        wsInstances.push(this);
        queueMicrotask(() => this.onopen?.({}));
      }
      send(data) {
        this.sent.push(new Uint8Array(data));
      }
      close() {
        this.readyState = 3;
      }
    }

    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWS;
    setMemoryAuthToken("tok-w3-vnc");
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-w3" }), { status: 200 });
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-w3", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        return new Response(
          JSON.stringify({
            state_seq: 401,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    try {
      initBrowserPane();
      store.state.session.status = "running";
      store.state.session.browser_enabled = true;
      store.state.session.phase = "running_tool";
      await openBrowserPane({ userInitiated: true });
      await flushMicrotasks();

      const ws = wsInstances[0];
      ws.onmessage?.({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([1, 1]).buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([0, 0, 0, 0]).buffer });
      await flushMicrotasks();
      const si = new Uint8Array(24);
      const dv = new DataView(si.buffer);
      dv.setUint16(0, 800, false);
      dv.setUint16(2, 600, false);
      si[4] = 32; si[5] = 24; si[7] = 1;
      dv.setUint16(8, 255, false); dv.setUint16(10, 255, false); dv.setUint16(12, 255, false);
      ws.onmessage?.({ data: si.buffer });
      await flushMicrotasks();

      // 1a) Rejection due to 4-file cap must NOT be overwritten by "ok" snapshot toast
      store.composerFiles = [
        { name: "1.txt", size: 1, ext: "txt", data: "" },
        { name: "2.txt", size: 1, ext: "txt", data: "" },
        { name: "3.txt", size: 1, ext: "txt", data: "" },
        { name: "4.txt", size: 1, ext: "txt", data: "" },
      ];
      els.browserSnapshotBtn.click();
      assert.equal(els.toastPolite.children.length, 0);
      assert.equal(els.toastAssertive.children.length, 1);
      assert.match(els.toastAssertive.children[0].textContent, /до 4 файлов/);

      // 1b) Rejection while prompt inFlight must preserve amber toast
      store.composerFiles = [];
      store.inFlight.prompt = true;
      els.toastPolite.replaceChildren();
      els.toastAssertive.replaceChildren();
      els.browserSnapshotBtn.click();
      assert.equal(els.toastPolite.children.length, 1);
      assert.match(els.toastPolite.children[0].textContent, /Дождитесь окончания отправки/);

      // 1c) Valid snapshot succeeds and emits ok toast
      store.inFlight.prompt = false;
      els.toastPolite.replaceChildren();
      els.browserSnapshotBtn.click();
      assert.equal(store.composerFiles.length, 1);
      assert.equal(els.toastPolite.children.length, 1);
      assert.match(els.toastPolite.children[0].textContent, /Снимок браузера прикреплён/);

      // 2) Rapid wheel events flush pending release frame for previous coordinate before next wheel press
      await toggleBrowserTakeover(true);
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({
        type: "wheel",
        deltaMode: 0,
        deltaY: 40,
        deltaX: 0,
        clientX: 100,
        clientY: 75,
        preventDefault() {},
      });
      els.browserCanvas.dispatchEvent({
        type: "wheel",
        deltaMode: 0,
        deltaY: 40,
        deltaX: 0,
        clientX: 200,
        clientY: 150,
        preventDefault() {},
      });
      const immediatePtrs = ws.sent.filter((m) => m[0] === 5).map((m) => [
        m[1],
        new DataView(m.buffer).getUint16(2, false),
        new DataView(m.buffer).getUint16(4, false),
      ]);
      assert.deepEqual(immediatePtrs, [
        [16, 200, 150],
        [0, 200, 150],
        [16, 400, 300],
      ]);
      await waitForCondition(() => ws.sent.filter((m) => m[0] === 5).length >= 4);
      const finalPtrs = ws.sent.filter((m) => m[0] === 5).map((m) => [
        m[1],
        new DataView(m.buffer).getUint16(2, false),
        new DataView(m.buffer).getUint16(4, false),
      ]);
      assert.deepEqual(finalPtrs, [
        [16, 200, 150],
        [0, 200, 150],
        [16, 400, 300],
        [0, 400, 300],
      ]);
    } finally {
      globalThis.WebSocket = origWS;
    }
  });
});

describe("Wave 3 shared sse_client, assessment descriptors, and app.js startup wiring", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(async () => {
    try {
      const bp = await import("../web/modules/browser_pane.js");
      bp.resetBrowserPaneForTest();
    } catch {
      /* ignore */
    }
    delete globalThis.__QWEN_SKIP_AUTO_INIT__;
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("createSseSyncClient manages transient backoff, fallback polling, recovery, ensureCookielessTabToken, and resolveCookieRejectionAuth", async () => {
    const {
      createSseSyncClient,
      ensureCookielessTabToken,
      resolveCookieRejectionAuth,
    } = await import("../web/modules/sse_client.js");

    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const timers = [];
    const cleared = new Set();
    let timerId = 50000;
    globalThis.setTimeout = (fn, delay) => {
      const id = ++timerId;
      timers.push({ id, fn, delay });
      return id;
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id >= 50000) cleared.add(id);
      else origClearTimeout(id);
    };

    const OrigEventSource = globalThis.EventSource;
    const sources = [];
    globalThis.EventSource = class extends OrigEventSource {
      constructor(url) {
        super(url);
        sources.push(this);
      }
    };

    try {
      const statuses = [];
      let pollCount = 0;
      let connectedCount = 0;
      const client = createSseSyncClient({
        path: "/api/events",
        events: ["snapshot"],
        transientBackoffMs: [800, 1600],
        steadyRetryIntervalMs: 5000,
        exhaustBackoffOnFallback: false,
        onStatusChange: (st) => statuses.push(st),
        onConnected: () => {
          connectedCount += 1;
        },
        pollOnce: async () => {
          pollCount += 1;
          return true;
        },
      });

      client.connect();
      assert.equal(sources.length, 1);
      assert.deepEqual(statuses, ["connecting"]);

      // 1st and 2nd disconnects schedule transient backoff (800ms, then 1600ms)
      await sources[0].onerror();
      assert.equal(timers.find((t) => !cleared.has(t.id) && t.delay === 800)?.delay, 800);
      timers.find((t) => !cleared.has(t.id) && t.delay === 800).fn();
      assert.equal(sources.length, 2);

      await sources[1].onerror();
      assert.equal(timers.find((t) => !cleared.has(t.id) && t.delay === 1600)?.delay, 1600);
      timers.find((t) => !cleared.has(t.id) && t.delay === 1600).fn();
      assert.equal(sources.length, 3);

      // 3rd disconnect exhausts transient backoff -> enters fallback polling + 5000ms steady retry
      await sources[2].onerror();
      await flushMicrotasks();
      assert.equal(client.isPolling(), true);
      assert.equal(pollCount, 1);
      assert.equal(statuses.at(-1), "fallback");
      const steadyTimer = timers.find((t) => !cleared.has(t.id) && t.delay === 5000);
      assert.ok(steadyTimer);

      steadyTimer.fn();
      assert.equal(sources.length, 4);
      for (const fn of sources[3].listeners.get("open") || []) fn();
      assert.equal(client.isConnected(), true);
      assert.equal(client.isPolling(), false);
      assert.equal(connectedCount, 1);
      assert.equal(statuses.at(-1), "connected");

      client.reset();
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      globalThis.EventSource = OrigEventSource;
    }

    // Shared auth recovery helpers
    let savedTok = "";
    let missingCalled = 0;
    const recovered = await ensureCookielessTabToken({
      isCookieless: () => true,
      getToken: () => "",
      requestTabToken: async () => "tab-tok-shared",
      setToken: (tok) => {
        savedTok = tok;
      },
      onMissingToken: () => {
        missingCalled += 1;
      },
    });
    assert.equal(recovered, "tab-tok-shared");
    assert.equal(savedTok, "tab-tok-shared");
    assert.equal(missingCalled, 0);

    await ensureCookielessTabToken({
      isCookieless: () => true,
      getToken: () => "",
      requestTabToken: async () => "",
      onMissingToken: () => {
        missingCalled += 1;
      },
    });
    assert.equal(missingCalled, 1);

    let cookielessFlag = false;
    let persisted = "";
    const resolved = await resolveCookieRejectionAuth({
      probe: async () => ({ rejected: true, reachable: true }),
      setCookieless: (v) => {
        cookielessFlag = v;
      },
      getToken: () => "existing-tok",
      persistToken: (tok) => {
        persisted = tok;
      },
    });
    assert.equal(cookielessFlag, true);
    assert.equal(persisted, "existing-tok");
    assert.equal(resolved.token, "existing-tok");
  });

  it("shared assessment descriptors format outcomes, diagnostics, comparison, and OpenAPI details identically", async () => {
    const {
      COMPARISON_TABLE_HEADERS,
      formatComparisonDetailsSpec,
      formatDiagnosticsDetailsSpec,
      formatOutcomeSummaryEntry,
      formatSpecDetailsSpec,
    } = await import("../web/modules/assessment_helpers.js");
    const {
      createAssessmentOutcomesTableElement,
    } = await import("../web/modules/assessment_renderers.js");

    const entry = formatOutcomeSummaryEntry({
      scenario: "cors",
      status: "finding",
      detail: "Reflected ACAO",
      diagnostics: { owasp_api: "API8:2023", cwe: "CWE-942", method: "GET", path: "/probe", status: 200 },
    });
    assert.equal(entry.scenarioLabel, "CORS");
    assert.equal(entry.owaspApi, "API8:2023");
    assert.equal(entry.cwe, "CWE-942");

    const diagSpec = formatDiagnosticsDetailsSpec(entry.diagnostics);
    assert.ok(diagSpec);
    assert.match(diagSpec.summaryText, /^Диагностика/);
    assert.ok(diagSpec.items.some((it) => it.value === "GET /probe"));

    const cmpSpec = formatComparisonDetailsSpec([{ role: "Owner", method: "GET", status: 200, bytes: 42 }]);
    assert.ok(cmpSpec);
    assert.deepEqual(cmpSpec.headers, COMPARISON_TABLE_HEADERS);
    assert.equal(cmpSpec.rows[0].statusText, "200");

    const specDetails = formatSpecDetailsSpec({ title: "Shop API", api_version: "1.2", endpoint_count: 5 });
    assert.equal(specDetails.headline, "OpenAPI: Shop API v1.2 · endpoints: 5");

    const tableWrap = createAssessmentOutcomesTableElement([
      {
        scenario: "cors",
        status: "finding",
        detail: "Reflected ACAO",
        diagnostics: { owasp_api: "API8:2023", cwe: "CWE-942", method: "GET", path: "/probe", status: 200 },
      },
    ]);
    assert.ok(tableWrap);
    assert.match(tableWrap.textContent, /CORS/);
    assert.match(tableWrap.textContent, /API8:2023/);
    assert.match(tableWrap.textContent, /CWE-942/);
  });

  it("web/app.js startInitialWorkbenchSync and init wire cookieless tab recovery, auth failure, and state callbacks", async () => {
    globalThis.__QWEN_SKIP_AUTO_INIT__ = true;
    const { init, startInitialWorkbenchSync } = await import("../web/app.js");

    // 1) Cookieless tab token recovery succeeds from sibling tab over BroadcastChannel
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installWorkbenchElements(domEnv);
    refreshEls();
    initAuthToken();
    assert.equal(isCookielessMode(), true);
    assert.equal(getAuthToken(), "");

    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.addEventListener("message", (ev) => {
      if (ev.data?.type === "auth-token-request") {
        peer.postMessage({ type: "auth-token-response", requestId: ev.data.requestId, token: "tab-app-tok" });
      }
    });
    const OrigEventSource = globalThis.EventSource;
    const sseSources = [];
    globalThis.EventSource = class extends OrigEventSource {
      constructor(url) {
        super(url);
        sseSources.push(this);
      }
    };
    globalThis.fetch = async (url) => {
      if (url === "/api/events") return new Response("", { status: 200 });
      return new Response(JSON.stringify({ csrf_token: "csrf-app" }), { status: 200 });
    };

    await startInitialWorkbenchSync();
    assert.equal(getAuthToken(), "tab-app-tok");
    assert.equal(store.authFailed, false);
    peer.close();

    // 2) init() with cookieless mode and no sibling tab handles auth failure cleanly & wires state/browser callbacks
    resetTransportStateForTest();
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installWorkbenchElements(domEnv);
    domEnv.registerEl("toast-polite", "div", domEnv.doc.body);
    domEnv.registerEl("toast-assertive", "div", domEnv.doc.body);
    refreshEls();

    try {
      init();
      await waitForCondition(() => store.authFailed === true && els.authErrorBanner.hidden === false);
      assert.equal(store.authFailed, true);
      assert.equal(els.authErrorBanner.hidden, false);

      applyState({
        state_seq: 10,
        session: {
          status: "running",
          phase: "waiting_takeover",
          browser_enabled: true,
          browser_takeover: true,
        },
        health: {},
      });
      assert.equal(els.toggleBrowserBtn.classList.contains("is-takeover"), true);
      assert.equal(els.phaseBanner.hidden, false);
    } finally {
      globalThis.EventSource = OrigEventSource;
    }
  });
});

describe("Wave 4 progress SSE, search/bulk triage, handoff, and modal sync", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    domEnv.registerEl("browser-send-assessment-link", "a", domEnv.byId.get("browser-pane"), {
      hidden: true,
    });
    refreshEls();
  });

  afterEach(async () => {
    teardownAssessmentPageForTest();
    try {
      const bp = await import("../web/modules/browser_pane.js");
      bp.resetBrowserPaneForTest();
    } catch {
      /* ignore */
    }
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv.restore();
  });

  it("streams real-time assessment_progress on / (state monotonicity + phase banner) and /assessment (progress bar + dedup + reset)", async () => {
    // 1) Workbench / state & phase banner
    applyState({
      state_seq: 10,
      session: { status: "running", phase: "running_tool", browser_enabled: false },
      health: {},
    });
    applyIncrementalEvent("assessment_started", {
      state_seq: 11,
      run_id: "run-chat-1",
      source: "chat",
      mode: "active",
      url: "https://target.test/search",
    });
    renderPhaseBanner();
    assert.match(els.phaseBannerSub.textContent, /Выполняется проверка \(active\)/);

    applyIncrementalEvent("assessment_progress", {
      state_seq: 12,
      run_id: "run-chat-1",
      source: "chat",
      mode: "active",
      completed: 2,
      total: 5,
      check: "cors",
      requests: 4,
      findings_count: 1,
    });
    renderPhaseBanner();
    assert.match(els.phaseBannerSub.textContent, /2\/5/);
    assert.match(els.phaseBannerSub.textContent, /CORS/);
    assert.match(els.phaseBannerSub.textContent, /запросов 4, находок 1/);

    // Out-of-order stale state_seq and mismatched run_id are ignored cleanly
    applyIncrementalEvent("assessment_progress", {
      state_seq: 9,
      run_id: "run-chat-1",
      source: "chat",
      completed: 1,
      total: 5,
      requests: 1,
      findings_count: 0,
    });
    assert.equal(store.activeAssessment.progress.completed, 2);

    applyIncrementalEvent("assessment_progress", {
      state_seq: 13,
      run_id: "different-run",
      source: "chat",
      completed: 4,
      total: 5,
      requests: 9,
      findings_count: 3,
    });
    assert.equal(store.activeAssessment.progress.completed, 2);

    applyIncrementalEvent("assessment_finished", {
      state_seq: 14,
      run_id: "run-chat-1",
      source: "chat",
      mode: "active",
    });
    assert.equal(store.activeAssessment, null);

    // 2) Standalone /assessment live progress bar + BroadcastChannel dedup + finish reset
    domEnv.restore();
    domEnv = installMockDom({ cookieEnabled: true });
    installAssessmentDom(domEnv);

    const sseInstances = [];
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class extends OrigEventSource {
      constructor(url) {
        super(url);
        sseInstances.push(this);
      }
    };
    globalThis.fetch = async (url) => {
      if (url === "/api/assessment/catalog") {
        return new Response(JSON.stringify({ scenarios: {}, api_checks: {} }), { status: 200 });
      }
      return new Response(JSON.stringify({ state_seq: 1, csrf_token: "csrf-w4" }), { status: 200 });
    };

    try {
      const page = initAssessmentPage({ initAuth: true, enableLiveSync: true });
      await page.syncReady;
      const es = sseInstances.at(-1);
      assert.ok(es);
      assert.ok(es.listeners.has("assessment_progress"));

      const progressWrap = domEnv.byId.get("assessment-progress-wrap");
      const progressText = domEnv.byId.get("assessment-progress-text");
      const progressBar = domEnv.byId.get("assessment-progress-bar");
      const syncMsg = domEnv.byId.get("assessment-sync-message");
      assert.equal(progressWrap.hidden, true);

      const progressPayload = {
        state_seq: 20,
        run_id: "run-chat-2",
        source: "chat",
        mode: "api",
        url: "https://api.example.com/v1/items?token=supersecret",
        completed: 3,
        total: 6,
        check: "jwt_none",
        requests: 8,
        findings_count: 2,
      };
      for (const fn of es.listeners.get("assessment_progress")) {
        fn({ data: JSON.stringify(progressPayload) });
      }
      assert.equal(progressWrap.hidden, false);
      assert.equal(progressBar.value, 3);
      assert.equal(progressBar.max, 6);
      assert.match(progressText.textContent, /Чат:/);
      assert.match(progressText.textContent, /3\/6/);
      assert.doesNotMatch(syncMsg.textContent, /supersecret/);
      assert.match(syncMsg.textContent, /%5BREDACTED%5D|\[REDACTED\]/i);

      // Duplicate frame delivered over BroadcastChannel does not overwrite newer state or fail
      const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
      peer.postMessage({
        type: "assessment-event",
        eventName: "assessment_progress",
        payload: { ...progressPayload, state_seq: 19, completed: 1 },
      });
      assert.equal(progressBar.value, 3);
      peer.close();

      // Finished event hides progress bar & resets meters
      for (const fn of es.listeners.get("assessment_finished")) {
        fn({
          data: JSON.stringify({
            state_seq: 21,
            run_id: "run-chat-2",
            source: "chat",
            mode: "api",
            url: "https://api.example.com/v1/items",
            status: "finished",
            results: [],
            findings: [],
            requests: 8,
          }),
        });
      }
      assert.equal(progressWrap.hidden, true);
      assert.equal(progressBar.value, 0);
      assert.equal(progressBar.max, 1);
    } finally {
      globalThis.EventSource = OrigEventSource;
    }
  });

  it("supports finding text/regex search (with invalid regex fallback) and bulk status/delete triage", async () => {
    const fXss = {
      id: "f-xss",
      assetId: "asset-1",
      rule: "XSS",
      title: "Reflected XSS in query",
      severity: "high",
      source: "active",
      status: "open",
      target_url: "https://app.test/search",
      evidence: "<script>alert(1)</script>",
      recommendation: "Encode output",
      updatedAt: "2026-12-10T12:00:00.000Z",
      cwe: "CWE-79",
    };
    const fSqli = {
      id: "f-sqli",
      assetId: "asset-1",
      rule: "SQLI",
      title: "SQL error on id",
      severity: "critical",
      source: "active",
      status: "open",
      target_url: "https://app.test/item",
      evidence: "SQL syntax error",
      recommendation: "Use parameterized queries",
      updatedAt: "2026-12-10T12:01:00.000Z",
      cwe: "CWE-89",
    };
    const fHdr = {
      id: "f-hdr",
      assetId: "asset-1",
      rule: "HSTS",
      title: "Missing HSTS header",
      severity: "low",
      source: "active",
      status: "open",
      target_url: "https://app.test/",
      evidence: "No Strict-Transport-Security",
      recommendation: "Enable HSTS",
      updatedAt: "2026-12-10T12:02:00.000Z",
      cwe: "CWE-319",
    };

    assert.equal(matchesFindingTextQuery(fXss, "cwe-79"), true);
    assert.equal(matchesFindingTextQuery(fXss, "/xss|sqli/i"), true);
    assert.equal(matchesFindingTextQuery(fHdr, "/xss|sqli/i"), false);
    assert.equal(matchesFindingTextQuery({ ...fHdr, title: "Literal [unclosed" }, "/[unclosed/"), false);
    assert.equal(matchesFindingTextQuery({ ...fHdr, title: "Has /[unclosed/ text" }, "/[unclosed/"), true);
    assert.equal(filterAssessmentFindings([fXss, fSqli, fHdr], "asset-1", { query: "/xss|sql/i" }).length, 2);

    domEnv.restore();
    let confirmResult = false;
    domEnv = installMockDom({ confirmFn: () => confirmResult });
    installAssessmentDom(domEnv);
    domEnv.sessionStore.setItem(
      "qwen-ui-assessment-v1",
      JSON.stringify({
        assetId: "asset-1",
        report: {
          version: 1,
          assets: [{ id: "asset-1", name: "https://app.test", scope: "" }],
          findings: [fXss, fSqli, fHdr],
          checks: [],
        },
      })
    );

    initAssessmentPage({ initAuth: false });

    const searchInput = domEnv.byId.get("assessment-search-filter");
    const visibleCount = domEnv.byId.get("assessment-visible-count");
    const findingsList = domEnv.byId.get("assessment-findings");
    const bulkStatus = domEnv.byId.get("assessment-bulk-status");
    const bulkApply = domEnv.byId.get("assessment-bulk-apply");
    const bulkDelete = domEnv.byId.get("assessment-bulk-delete");

    assert.equal(findingsList.children.length, 3);
    assert.equal(visibleCount.textContent, "Показано: 3");

    searchInput.value = "/xss|sql/i";
    searchInput.dispatchEvent({ type: "input" });
    assert.equal(findingsList.children.length, 2);
    assert.equal(visibleCount.textContent, "Показано: 2 из 3");

    // Bulk apply updates only the 2 matching rows
    bulkStatus.value = "verified";
    bulkApply.click();
    let stored = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1")).report;
    assert.equal(stored.findings.find((f) => f.id === "f-xss").status, "verified");
    assert.equal(stored.findings.find((f) => f.id === "f-sqli").status, "verified");
    assert.equal(stored.findings.find((f) => f.id === "f-hdr").status, "open");

    // Bulk delete cancelled by confirm() keeps all 3 findings
    confirmResult = false;
    bulkDelete.click();
    await flushMicrotasks();
    stored = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1")).report;
    assert.equal(stored.findings.length, 3);

    // Bulk delete confirmed removes only the 2 matching rows and preserves f-hdr
    confirmResult = true;
    bulkDelete.click();
    await flushMicrotasks();
    stored = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1")).report;
    assert.deepEqual(stored.findings.map((f) => f.id), ["f-hdr"]);
    assert.equal(findingsList.children.length, 0);
    assert.equal(domEnv.byId.get("assessment-findings-empty").hidden, false);
    assert.equal(bulkApply.disabled, true);
    assert.equal(bulkDelete.disabled, true);
  });

  it("wires contextual /assessment handoffs, tool-args copy button, URLSearchParams prefill, and native dialog focus guard", async () => {
    // 1) buildAssessmentHandoffUrl secret redaction & unsafe scheme rejection
    const safeHandoff = buildAssessmentHandoffUrl({
      url: "https://app.test/api?api_key=secret123&page=2",
      method: "post",
      mode: "api",
    });
    assert.ok(safeHandoff.startsWith("/assessment?"));
    assert.doesNotMatch(safeHandoff, /secret123/);
    assert.match(safeHandoff, /method=POST/);
    assert.match(safeHandoff, /mode=api/);
    assert.equal(buildAssessmentHandoffUrl({ url: "javascript:alert(1)" }), "/assessment");

    // 2) markdown.js http code block renders contextual /assessment handoff link; non-http omits it
    const httpBlock = createCodeBlockElement("http", "POST /login HTTP/1.1\nHost: demo.local\n");
    const httpLinks = httpBlock.querySelectorAll("a").filter((a) => a.href.startsWith("/assessment"));
    assert.equal(httpLinks.length, 1);
    assert.match(httpLinks[0].href, /url=https%3A%2F%2Fdemo\.local%2Flogin/);
    assert.match(httpLinks[0].href, /method=POST/);

    const pyBlock = createCodeBlockElement("python", "print('https://demo.local')");
    assert.equal(pyBlock.querySelectorAll("a").length, 0);

    // 3) messages.js assessment_run + browser_navigate handoffs & tool-args copy button
    const clipboardWrites = [];
    const origClipboard = globalThis.navigator.clipboard;
    globalThis.navigator.clipboard = {
      async writeText(text) {
        clipboardWrites.push(text);
      },
    };
    try {
      store.state.messages = [
        {
          id: "m-assess-tool",
          role: "tool",
          name: "assessment_run",
          arguments: JSON.stringify({ url: "https://target.test/items?token=tok99", mode: "api" }),
          content: JSON.stringify({
            ok: true,
            mode: "api",
            method: "DELETE",
            requests: 1,
            findings: [],
            results: [],
          }),
          approved: true,
        },
        {
          id: "m-nav-tool",
          role: "tool",
          name: "browser_navigate",
          arguments: JSON.stringify({ url: "https://target.test/admin?secret=xyz" }),
          content: "Navigated to /admin",
          approved: true,
        },
      ];
      renderMessages();
      const assessCard = els.messagesList.children[0];
      const auditLinks = assessCard.querySelectorAll("a").filter((a) => a.href.startsWith("/assessment"));
      assert.equal(auditLinks.length, 1);
      assert.match(auditLinks[0].href, /mode=api/);
      assert.match(auditLinks[0].href, /method=DELETE/);
      assert.doesNotMatch(auditLinks[0].href, /tok99/);

      const copyArgsBtn = assessCard.querySelectorAll("button").find((b) => b.textContent === "Копировать параметры");
      assert.ok(copyArgsBtn);
      copyArgsBtn.click();
      await flushMicrotasks();
      assert.equal(clipboardWrites.length, 1);
      assert.doesNotMatch(clipboardWrites[0], /tok99/);

      const navCard = els.messagesList.children[1];
      const navLinks = navCard.querySelectorAll("a").filter((a) => a.href.startsWith("/assessment"));
      assert.equal(navLinks.length, 1);
      assert.doesNotMatch(navLinks[0].href, /xyz/);
    } finally {
      globalThis.navigator.clipboard = origClipboard;
    }

    // 4) browser_pane.js #browser-send-assessment-link toggles with active browser_* HTTP(S) target
    const bp = await import("../web/modules/browser_pane.js");
    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });
    const origWs = globalThis.WebSocket;
    globalThis.WebSocket = class {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
      }
      close() {}
    };
    globalThis.fetch = async (url) => {
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ticket: "tk-w4" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    try {
      applyState({
        state_seq: 30,
        session: {
          status: "running",
          browser_enabled: true,
          active_tool: { name: "browser_navigate", target: "https://shop.test/checkout?token=abc" },
        },
        health: {},
      });
      await bp.renderBrowserPane();
      assert.equal(els.browserSendAssessmentLink.hidden, false);
      assert.match(els.browserSendAssessmentLink.href, /^\/assessment\?url=/);
      assert.doesNotMatch(els.browserSendAssessmentLink.href, /=abc\b/);

      applyState({
        state_seq: 31,
        session: { status: "running", browser_enabled: true, active_tool: null },
        health: {},
      });
      await bp.renderBrowserPane();
      assert.equal(els.browserSendAssessmentLink.hidden, false);
      assert.match(els.browserSendAssessmentLink.href, /^\/assessment\?url=/);

      applyState({
        state_seq: 32,
        session: { status: "stopped", browser_enabled: false, active_tool: null },
        health: {},
      });
      await bp.renderBrowserPane();
      assert.equal(els.browserSendAssessmentLink.hidden, true);
      assert.equal(els.browserSendAssessmentLink.href, "/assessment");
    } finally {
      bp.resetBrowserPaneForTest();
      globalThis.WebSocket = origWs;
    }

    // 5) modals.js native <dialog> integration in getOpenNativeDialog/hasOpenModal/syncBackgroundInertness
    const dialog = domEnv.registerEl("chat-commands", "dialog", domEnv.doc.body);
    assert.equal(hasOpenModal(), false);
    dialog.open = true;
    assert.equal(getOpenNativeDialog(), dialog);
    assert.equal(hasOpenModal(), true);
    assert.equal(getTopOpenModal(), dialog);
    syncBackgroundInertness();
    assert.equal(els.appShell.inert, true);
    dialog.open = false;
    syncBackgroundInertness();
    assert.equal(els.appShell.inert, false);

    // 6) assessment.js startup ?url=&method=&mode= prefill + secret redaction + history.replaceState cleanup
    domEnv.restore();
    domEnv = installMockDom({
      search: "?url=https%3A%2F%2Fnewapp.test%2Fv1%2Forders%3Ftoken%3Dsecret&method=patch&mode=api&keep=1",
    });
    installAssessmentDom(domEnv);
    initAssessmentPage({ initAuth: false });

    assert.equal(domEnv.historyCalls.length, 1);
    assert.equal(domEnv.historyCalls[0].url, "/?keep=1");
    assert.match(domEnv.byId.get("assessment-api-url").value, /^https:\/\/newapp\.test\/v1\/orders\?token=/);
    assert.doesNotMatch(domEnv.byId.get("assessment-api-url").value, /secret/);
    assert.equal(domEnv.byId.get("assessment-api-method").value, "PATCH");
    assert.match(domEnv.byId.get("assessment-api-message").textContent, /подставлены из перехода/);

    teardownAssessmentPageForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "?url=javascript%3Aalert(1)&method=NOPE&mode=active" });
    installAssessmentDom(domEnv);
    initAssessmentPage({ initAuth: false });
    assert.equal(domEnv.historyCalls[0].url, "/");
    assert.equal(domEnv.byId.get("assessment-active-url").value, "");
    assert.equal(domEnv.byId.get("assessment-active-method").value, "GET:query");
  });
});

describe("Wave 6 checks, exports, UX edge cases, and untested assessment modules", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(() => {
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv.restore();
  });

  it("assessment_checks detects HTTP preambles/weak CSP/HSTS/Referrer/CORS/SameSite, Docker Binds/no-new-privs/null User, and multiline/new Python rules", () => {
    const httpWithPreamble = [
      "HTTP/1.1 100 Continue",
      "",
      "HTTP/1.1 200 OK",
      "Content-Type: text/html; charset=utf-8",
      "Content-Security-Policy: default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
      "Access-Control-Allow-Origin: *",
      "Access-Control-Allow-Credentials: true",
      "Set-Cookie: sid=xyz; SameSite=None; HttpOnly",
      "",
      "<html></html>",
    ].join("\r\n");
    const httpFindings = runAssessmentChecks("http", httpWithPreamble);
    const httpByRule = Object.fromEntries(httpFindings.map((f) => [f.rule, f]));
    assert.ok(httpByRule["http.csp-weak"]);
    assert.ok(!httpByRule["http.csp"]);
    assert.ok(httpByRule["http.hsts"]);
    assert.ok(httpByRule["http.referrer-policy"]);
    assert.equal(httpByRule["http.referrer-policy"].cwe, "CWE-116");
    assert.equal(getRetestScenario("active.hsts"), "headers");
    assert.equal(getRetestScenario("active.cookie-flags"), "headers");
    assert.equal(getRetestScenario("active.referrer-policy"), "headers");
    const hstsHeaderCb = { value: "headers", checked: false, disabled: false };
    const hstsPrep = prepareRetestForm({
      finding: {
        source: "active",
        rule: "active.hsts",
        target_url: "https://app.example.org/login",
        method: "GET",
      },
      urlEl: { value: "", checkValidity: () => true },
      methodEl: { value: "GET:query", options: [{ value: "GET:query" }], dispatchEvent() {} },
      parameterEl: { value: "" },
      formEl: { querySelectorAll: () => [hstsHeaderCb] },
    });
    assert.equal(hstsPrep.ok, true);
    assert.equal(hstsHeaderCb.checked, true);
    assert.equal(httpByRule["http.cors-wildcard-credentials"].severity, "high");
    assert.equal(httpByRule["http.cookie-samesite"].severity, "medium");

    const nullOriginHttp = runAssessmentChecks(
      "http",
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: null\r\n\r\n{}"
    );
    assert.ok(nullOriginHttp.some((f) => f.rule === "http.cors-null-origin"));

    const dockerRes = runAssessmentChecks(
      "docker",
      JSON.stringify({
        Config: {},
        HostConfig: {
          CapAdd: ["CAP_SYS_RAWIO"],
          Binds: ["/var/run/docker.sock:/var/run/docker.sock:ro"],
          SecurityOpt: [],
        },
      })
    );
    const dockerRules = new Set(dockerRes.map((f) => f.rule));
    assert.ok(dockerRules.has("docker.root-user"));
    assert.ok(dockerRules.has("docker.capabilities"));
    assert.ok(dockerRules.has("docker.daemon-socket"));
    assert.ok(dockerRules.has("docker.no-new-privileges"));

    const pyCode = [
      "# yaml.load(untrusted)",
      "cfg = yaml.load(raw_text)",
      "safe_cfg = yaml.load(raw_text, Loader=yaml.SafeLoader)",
      "subprocess.run(",
      "  'id',",
      "  shell=True",
      ")",
      "requests.get(",
      "  'https://example.org',",
      "  verify=False",
      ")",
      "app.run(",
      "  host='0.0.0.0',",
      "  debug=True",
      ")",
      "obj = pickle.loads(blob)",
    ].join("\n");
    const pyFindings = runAssessmentChecks("source", pyCode);
    const pyRules = new Set(pyFindings.map((f) => f.rule));
    assert.ok(pyRules.has("source.python.unsafe-yaml"));
    assert.ok(pyRules.has("source.python.subprocess-shell"));
    assert.ok(pyRules.has("source.python.tls-verification"));
    assert.ok(pyRules.has("source.python.debug"));
    assert.ok(pyRules.has("source.python.bind-all-interfaces"));
    assert.ok(pyRules.has("source.python.unsafe-eval-pickle"));
  });

  it("assessment_exports preserves SARIF defaultConfiguration/distinct titles/redacted summaries and emits severity-sorted printable HTML", () => {
    const report = {
      assets: [{ id: "a1", name: "https://app.test", scope: "" }],
      findings: [
        {
          id: "f-low",
          assetId: "a1",
          rule: "MANUAL",
          severity: "low",
          status: "fixed",
          title: "Minor banner",
          evidence: "Server header",
          recommendation: "Trim",
          owasp_api: "API8:2023",
        },
        {
          id: "f-crit",
          assetId: "a1",
          rule: "MANUAL",
          severity: "critical",
          status: "open",
          title: "Critical auth bypass",
          evidence: "Admin access without JWT",
          recommendation: "Enforce auth",
          owasp_api: "API2:2023",
          cwe: "CWE-287",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-14T12:00:00.000Z",
          count: 1,
          summary: "Checked https://app.test/auth?token=leaked99\nline2",
        },
      ],
    };

    const sarif = toSarif(report);
    const driver = sarif.runs[0].tool.driver;
    assert.equal(driver.semanticVersion, "1.0.0");
    assert.equal(driver.rules.length, 1);
    assert.equal(driver.rules[0].defaultConfiguration.level, "error");
    assert.match(driver.rules[0].fullDescription.text, /Minor banner \| Critical auth bypass/);
    assert.equal(sarif.runs[0].results[1].properties.title, "Critical auth bypass");
    assert.doesNotMatch(JSON.stringify(sarif), /leaked99/);
    assert.match(sarif.runs[0].properties.checks[0].summary, /%5BREDACTED%5D/);

    const html = toHtml(report);
    assert.match(html, /@media print/);
    assert.match(html, /break-inside:avoid/);
    assert.match(html, /По статусам:/);
    assert.match(html, /OWASP API:/);
    assert.match(html, /sev-critical/);
    // Critical finding sorted before Low finding despite reverse insertion order
    assert.ok(html.indexOf("Critical auth bypass") < html.indexOf("Minor banner"));
  });

  it("exercises assessment_openapi.js, assessment_draft.js, assessment_queue.js, security_hints.js, flags.js saved key, and Wave 6 UX/a11y guards", async () => {
    // 1) assessment_openapi.js
    const openapiMod = await import("../web/modules/assessment_openapi.js");
    assert.equal(
      openapiMod.joinBaseAndPath("https://api.example.com/v2/", "/v2/orders?limit=10"),
      "https://api.example.com/v2/orders?limit=10"
    );
    assert.equal(
      openapiMod.joinBaseAndPath("https://api.example.com/v2", "/items"),
      "https://api.example.com/v2/items"
    );
    assert.equal(
      openapiMod.resolveEndpointUrl({ path: "/users" }, { servers: ["https://srv.example.com/api"] }),
      "https://srv.example.com/api/users"
    );
    assert.equal(openapiMod.formatOpenApiSampleBody({ a: 1 }), '{\n  "a": 1\n}');
    assert.equal(openapiMod.formatOpenApiSampleQuery({ page: 2, q: "ok" }), "page=2&q=ok");

    // 2) assessment_draft.js
    const draftMod = await import("../web/modules/assessment_draft.js");
    const emptyRep = { version: 1, assets: [], findings: [], checks: [] };
    assert.equal(draftMod.hasReportData(emptyRep), false);
    const repWithAsset = {
      version: 1,
      assets: [{ id: "a1", name: "https://app.test", scope: "" }],
      findings: [],
      checks: [],
    };
    assert.equal(
      draftMod.addFindingsToReport(
        repWithAsset,
        [{ rule: "XSS", title: "XSS", evidence: "x", severity: "high", recommendation: "fix", cwe: "CWE-79" }],
        "a1",
        "active"
      ),
      1
    );
    assert.equal(draftMod.hasReportData(repWithAsset), true);
    assert.equal(draftMod.persistDraftToSession(repWithAsset, "a1"), true);
    const loadedDraft = draftMod.loadSavedDraft({ enableLiveSync: false });
    assert.equal(loadedDraft.loadError, false);
    assert.equal(loadedDraft.pendingSavedDraft, null);
    assert.equal(loadedDraft.report.findings.length, 1);
    assert.equal(draftMod.hydrateDeferredDraft(null), null);
    assert.equal(draftMod.hydrateDeferredDraft({ report: repWithAsset, assetId: "a1" }).report.findings.length, 1);

    const lateCatalogReport = {
      ...repWithAsset,
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: new Date().toISOString(),
          count: 0,
          summary: "late catalog",
          outcomes: [{ scenario: "late.backend.rule", status: "clear", detail: "ok" }],
        },
      ],
    };
    assert.equal(draftMod.persistDraftToSession(lateCatalogReport, "a1"), true);
    assert.equal(draftMod.loadSavedDraft({ enableLiveSync: false }).pendingSavedDraft, null);
    const deferred = draftMod.loadSavedDraft({ enableLiveSync: true });
    assert.equal(deferred.loadError, true);
    assert.ok(deferred.pendingSavedDraft);
    assert.equal(draftMod.hydrateDeferredDraft(deferred.pendingSavedDraft), null);

    // 3) assessment_queue.js
    const queueMod = await import("../web/modules/assessment_queue.js");
    const abortErr = queueMod.createAbortError("stop");
    assert.equal(abortErr.name, "AbortError");
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      queueMod.waitQueueStep(10, { cancelled: true, controller: ac }),
      (e) => e.name === "AbortError"
    );
    const q = { cancelled: false, paused: true, controller: new AbortController(), resumeWaiter: null };
    const waitP = queueMod.waitWhilePausedOrDelay(0, q);
    await flushMicrotasks();
    assert.equal(typeof q.resumeWaiter, "function");
    q.paused = false;
    q.resumeWaiter();
    await waitP;

    // 4) security_hints.js readDockerSecurityContext & flags.js saved keySource
    const ctx = readDockerSecurityContext({
      ok: true,
      image_exists: true,
      apparmor_enabled: false,
      apparmor_loaded: false,
      apparmor_restrict_userns: false,
      unprivileged_userns_disabled: false,
    });
    assert.deepEqual(ctx, {
      dockerReady: true,
      apparmorEnabled: false,
      apparmorLoaded: false,
      restrictUserns: false,
      usernsDisabled: false,
    });
    assert.equal(getSecurityHint("unconfined", { ok: true, image_exists: true, apparmor_enabled: false }).cls, "is-info");
    assert.equal(getApparmorBannerState({ ok: true, image_exists: true, apparmor_enabled: false }, "auto").visible, false);
    assert.equal(getLlmKeyMeta({ key_sources: { openai: "saved" } }, "openai").isSet, true);

    // 5) attachments.js clipboard disambiguation, specific rejections, reading label & sendChatPrompt feedback
    els.toastPolite = domEnv.doc.createElement("div");
    els.toastAssertive = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };
    try {
      const attMod = await import("../web/modules/attachments.js");
      attMod.bindAttachments(renderComposer);
      applyState({
        state_seq: 1,
        session: { status: "running", phase: "idle", flags: { provider: "openai", model: "gpt-4o" } },
        health: { llm: { provider: "openai", api_keys_set: { openai: true } } },
      });
      let resolveSlowBuf;
      const slowFile = {
        name: "",
        type: "image/png",
        size: 10,
        arrayBuffer: () => new Promise((r) => { resolveSlowBuf = r; }),
      };
      const fastClip = new File(["img2"], "", { type: "image/png" });
      attMod.attachFilesToComposer([slowFile, fastClip], renderComposer);
      assert.deepEqual(
        store.composerFiles.map((f) => f.name),
        ["Снимок.png", "Снимок-2.png"]
      );
      assert.equal(els.composerSendLabel.textContent, "Чтение…");
      els.toastPolite.replaceChildren();
      assert.equal(await sendChatPrompt("", { clearComposer: true }), false);
      assert.match(els.toastPolite.textContent, /считываются/);
      resolveSlowBuf(new Uint8Array([1, 2, 3]).buffer);
      await flushMicrotasks();

      // Oversized total batch message distinguishes size limit
      els.toastAssertive.replaceChildren();
      assert.equal(
        attMod.attachFilesToComposer([{ name: "huge.txt", size: 9 * 1024 * 1024, arrayBuffer: async () => new ArrayBuffer(1) }], renderComposer),
        false
      );
      assert.match(els.toastAssertive.textContent, /8 МиБ/);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }

    // 6) messages.js keyboard-focusable scrollable tool <pre> blocks
    store.state.messages = [
      {
        id: "m-scroll-a11y",
        role: "tool",
        name: "bash",
        arguments: JSON.stringify({ command: "echo hi" }),
        content: "hello",
        approved: true,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    const argsPre = card.querySelector(".tool-args-block");
    const outPre = card.querySelector(".tool-output-pre");
    assert.equal(argsPre.getAttribute("tabindex"), "0");
    assert.equal(outPre.getAttribute("tabindex"), "0");
  });
});

describe("Wave 7 HTTP Repeater, OpenAPI multi-select, queue retry, scanner ingest, and VNC/dialog a11y", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(() => {
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv.restore();
  });

  it("settles replaced dialogs without a delayed close taking focus from the new dialog", async () => {
    const { openConfirmDialog, openPromptDialog } = await import("../web/modules/utils.js");
    const trigger = els.sessionStartBtn;
    trigger.focus();
    for (const [open, id, initial, cancelled] of [
      [openConfirmDialog, "qwen-confirm-dialog", "qwen-dialog-confirm", false],
      [openPromptDialog, "qwen-prompt-dialog", "qwen-dialog-input", null],
    ]) {
      for (const delayed of [false, true]) {
        const first = open("Первый");
        const previous = domEnv.doc.getElementById(id);
        if (delayed) {
          previous.close = (result) => {
            previous.open = false;
            previous.returnValue = result;
          };
        }
        const second = open("Второй");
        assert.equal(previous.open, false);
        assert.equal(previous.isConnected, false);
        assert.equal(domEnv.doc.querySelectorAll("#" + id).length, 1);
        const current = domEnv.doc.getElementById(id);
        assert.ok(current.open);
        assert.equal(domEnv.doc.activeElement, domEnv.doc.getElementById(initial));
        if (delayed) previous.dispatchEvent({ type: "close" });
        assert.equal(await first, cancelled);
        assert.equal(domEnv.doc.activeElement, domEnv.doc.getElementById(initial));
        current.close();
        assert.equal(await second, cancelled);
        assert.equal(domEnv.doc.activeElement, trigger);
        assert.equal(Boolean(els.appShell.inert), false);
      }
    }
  });

  it("provides accessible <dialog> confirm/prompt helpers, Ctrl+K toggle, #command-history focus return, and markdown diff compare", async () => {
    const utilsMod = await import("../web/modules/utils.js");
    const { bindCommands } = await import("../web/modules/chat_commands.js");
    const { handleOpenSessionsModal } = await import("../web/modules/actions.js");

    // 1) Accessible confirm & prompt <dialog> interaction + focus restoration
    const triggerBtn = domEnv.doc.createElement("button");
    domEnv.doc.body.appendChild(triggerBtn);
    triggerBtn.focus();

    const confirmPromise = utilsMod.openConfirmDialog({
      title: "Delete?",
      message: "Remove entry?",
      confirmLabel: "Delete",
      danger: true,
    });
    const confirmDlg = domEnv.doc.getElementById("qwen-confirm-dialog");
    assert.ok(confirmDlg);
    assert.equal(confirmDlg.open, true);
    assert.equal(domEnv.doc.activeElement, domEnv.doc.getElementById("qwen-dialog-cancel"));
    domEnv.doc.getElementById("qwen-dialog-confirm").click();
    assert.equal(await confirmPromise, true);
    assert.equal(domEnv.doc.getElementById("qwen-confirm-dialog"), null);
    assert.equal(domEnv.doc.activeElement, triggerBtn);

    const promptPromise = utilsMod.openPromptDialog({
      title: "Rename",
      message: "New name:",
      defaultValue: "old-name",
    });
    const promptInput = domEnv.doc.getElementById("qwen-dialog-input");
    assert.equal(promptInput.value, "old-name");
    promptInput.value = "new-name";
    domEnv.doc.getElementById("qwen-prompt-dialog").querySelector("form").dispatchEvent({
      type: "submit",
      preventDefault() {},
    });
    assert.equal(await promptPromise, "new-name");
    assert.equal(domEnv.doc.activeElement, triggerBtn);

    // 2) #chat-commands Ctrl+K toggle, #command-history -> #sessions-modal focus return & markdown diff summary
    const cmdDialog = domEnv.registerEl("chat-commands", "dialog");
    cmdDialog.open = false;
    for (const [id, tag] of [
      ["open-commands", "button"],
      ["commands-title", "h3"],
      ["commands-close", "button"],
      ["command-history", "button"],
      ["command-cost", "button"],
      ["command-copy", "button"],
      ["command-compare", "button"],
      ["font-label", "span"],
      ["chat-size", "select"],
      ["commands-language", "select"],
      ["chat-copy", "section"],
      ["copy-label", "span"],
      ["copy-turn", "select"],
      ["copy-text", "textarea"],
      ["copy-note", "p"],
      ["copy-submit", "button"],
      ["chat-compare", "section"],
      ["compare-note", "p"],
      ["compare-session-a", "select"],
      ["compare-turn-a", "select"],
      ["compare-answer-a", "div"],
      ["compare-session-b", "select"],
      ["compare-turn-b", "select"],
      ["compare-answer-b", "div"],
      ["compare-diff-summary", "div"],
      ["commands-shortcuts-title", "summary"],
      ["shortcut-commands", "dd"],
      ["shortcut-send", "dd"],
      ["shortcut-newline", "dd"],
      ["shortcut-approve", "dd"],
      ["shortcut-browser-blur", "dd"],
      ["command-status", "p"],
    ]) {
      domEnv.registerEl(id, tag, cmdDialog);
    }
    refreshEls();
    domEnv.byId.get("chat-size").value = "14";
    domEnv.byId.get("commands-language").value = "ru";
    store.state.sessions = [
      { id: "s1", title: "A", model: "qwen" },
      { id: "s2", title: "B", model: "gpt-4o" },
    ];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/sessions/export") {
        const b = JSON.parse(init.body || "{}");
        return Response.json({
          messages: [
            {
              role: "assistant",
              content: b.id === "s1" ? "Line same\nLine A" : "Line same\nLine B",
            },
          ],
        });
      }
      return Response.json({ ok: true });
    };

    bindCommands(handleOpenSessionsModal, async () => {});
    const openBtn = domEnv.byId.get("open-commands");
    openBtn.focus();
    handleGlobalKeydown({
      key: "k",
      code: "KeyK",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
      repeat: false,
      isComposing: false,
      target: openBtn,
      preventDefault() {},
    });
    assert.equal(cmdDialog.open, true);

    // Clicking Ctrl+K while #chat-commands is open toggles it closed cleanly
    handleGlobalKeydown({
      key: "k",
      code: "KeyK",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
      repeat: false,
      isComposing: false,
      target: openBtn,
      preventDefault() {},
    });
    assert.equal(cmdDialog.open, false);

    // Compare answers populate markdown & diff summary
    openBtn.click();
    domEnv.byId.get("command-compare").click();
    await waitForCondition(() => !domEnv.byId.get("compare-diff-summary").hidden);
    assert.match(domEnv.byId.get("compare-diff-summary").textContent, /− 1.*• \+ 1/);

    // Transitioning #command-history -> #sessions-modal restores focus to #open-commands on modal close
    domEnv.byId.get("command-history").click();
    assert.equal(cmdDialog.open, false);
    assert.equal(els.sessionsModal.hidden, false);
    closeModal(els.sessionsModal);
    assert.equal(els.sessionsModal.hidden, true);
    assert.equal(domEnv.doc.activeElement, openBtn);
  });

  it("supports Wave 7 VNC RFB navigation shortcuts, split paste/clipboard popover, and ARIA/Pointer splitter", async () => {
    const bp = await import("../web/modules/browser_pane.js");
    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });
    els.toastPolite = domEnv.doc.createElement("div");
    const wsInstances = [];
    const wsSent = [];
    const origWS = globalThis.WebSocket;
    const origSetTimeout = globalThis.setTimeout;
    const origInnerWidth = domEnv.win.innerWidth;
    globalThis.setTimeout = (fn, delay = 0, ...args) =>
      delay >= 1000 ? 0 : origSetTimeout(fn, delay, ...args);
    domEnv.win.innerWidth = 1440;
    globalThis.WebSocket = class {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.binaryType = "arraybuffer";
        wsInstances.push(this);
        queueMicrotask(() => this.onopen?.({}));
      }
      send(data) {
        wsSent.push(new Uint8Array(data));
      }
      close() {
        this.readyState = 3;
      }
    };
    setMemoryAuthToken("tok-vnc-w7");
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/browser/ws-ticket") {
        return Response.json({ ticket: "tk-w7" });
      }
      if (url === "/api/browser/takeover") {
        const body = JSON.parse(init.body || "{}");
        return Response.json({
          state_seq: 55,
          session: {
            ...store.state.session,
            browser_takeover: Boolean(body.enabled),
            phase: body.enabled ? "waiting_takeover" : "running_tool",
          },
        });
      }
      return Response.json({ csrf_token: "csrf-w7" });
    };
    const extractPressedKeysyms = (frames) =>
      frames
        .filter((m) => m[0] === 4 && m[1] === 1 && m.byteLength >= 8)
        .map((m) => new DataView(m.buffer, m.byteOffset, m.byteLength).getUint32(4, false));
    try {
      bp.initBrowserPane();
      store.state.session.status = "running";
      store.state.session.browser_enabled = true;
      await bp.openBrowserPane({ userInitiated: true });
      await waitForCondition(() => wsInstances.length === 1);
      const ws = wsInstances[0];
      ws.onmessage?.({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([1, 1]).buffer });
      await flushMicrotasks();
      ws.onmessage?.({ data: new Uint8Array([0, 0, 0, 0]).buffer });
      await flushMicrotasks();
      const initBuf = new Uint8Array(24);
      const dv = new DataView(initBuf.buffer);
      dv.setUint16(0, 800, false);
      dv.setUint16(2, 600, false);
      initBuf[4] = 32;
      initBuf[5] = 24;
      initBuf[7] = 1;
      dv.setUint16(8, 255, false);
      dv.setUint16(10, 255, false);
      dv.setUint16(12, 255, false);
      initBuf[15] = 8;
      initBuf[16] = 16;
      ws.onmessage?.({ data: initBuf.buffer });
      await flushMicrotasks();

      els.browserTakeoverBtn.click();
      await waitForCondition(() => store.state.session.browser_takeover === true);

      wsSent.length = 0;
      els.browserNavBackBtn.click();
      assert.deepEqual(extractPressedKeysyms(wsSent), [0xffe9, 0xff51]);

      wsSent.length = 0;
      els.browserNavForwardBtn.click();
      assert.deepEqual(extractPressedKeysyms(wsSent), [0xffe9, 0xff53]);

      wsSent.length = 0;
      els.browserNavReloadBtn.click();
      assert.deepEqual(extractPressedKeysyms(wsSent), [0xffe3, 0x0072]);

      wsSent.length = 0;
      els.toastPolite.replaceChildren();
      els.browserPasteBtn.click();
      els.browserPasteInput.value = "Привет";
      els.browserPasteClipboardBtn.click();
      assert.ok(wsSent.some((m) => m[0] === 6));
      assert.match(els.toastPolite.textContent, /Latin-1/i);

      els.browserSplitter.dispatchEvent({
        type: "pointerdown",
        pointerId: 7,
        clientX: 900,
        preventDefault() {},
      });
      els.browserSplitter.dispatchEvent({ type: "pointermove", pointerId: 7, clientX: 800 });
      els.browserSplitter.dispatchEvent({ type: "pointerup", pointerId: 7 });
      const valNow = Number(els.browserSplitter.getAttribute("aria-valuenow"));
      assert.ok(valNow >= 360);
      assert.equal(els.browserSplitter.getAttribute("aria-valuemin"), "360");
      assert.ok(Number(els.browserSplitter.getAttribute("aria-valuemax")) >= 360);
    } finally {
      bp.resetBrowserPaneForTest();
      globalThis.WebSocket = origWS;
      globalThis.setTimeout = origSetTimeout;
      domEnv.win.innerWidth = origInnerWidth;
    }
  });

  it("wires HTTP Repeater + Diff, OpenAPI multi-select queue + retry-failed, presets, and bash scanner import handoff", async () => {
    const assessMod = await import("../web/assessment.js");
    const msgMod = await import("../web/modules/messages.js");

    // 1) Scanner detection & secret scrubbing on bash tool card
    const rawNuclei =
      '\u001b[32m{"template-id":"cors-misconfig","info":{"severity":"medium"},"matched-at":"https://target.test/api?token=secret123"}\u001b[0m';
    const detected = assessMod.detectScannerToolOutput("bash", rawNuclei);
    assert.deepEqual(detected, { tool: "nuclei", count: 1 });
    const scrubbed = assessMod.redactScannerContentForHandoff(
      `${rawNuclei}\nAuthorization: Bearer topsecret-jwt`
    );
    assert.equal(scrubbed.includes("secret123"), false);
    assert.equal(scrubbed.includes("topsecret-jwt"), false);

    store.state.messages = [
      {
        id: "m-bash-nuclei",
        role: "tool",
        name: "bash",
        arguments: JSON.stringify({ command: "nuclei -jsonl -u https://target.test" }),
        content: rawNuclei,
        approved: true,
      },
    ];
    msgMod.renderMessages();
    const bashCard = els.messagesList.children[0];
    const importLink = bashCard.querySelectorAll("a").find((a) => a.href.includes("scan_import="));
    assert.ok(importLink);
    assert.match(importLink.href, /mode=scan/);
    importLink.click();

    const scanIdParam = new URLSearchParams(importLink.href.split("?")[1]).get("scan_import");
    assert.ok(scanIdParam);

    // 2) Switch to /assessment DOM with scan_import handoff
    domEnv.restore();
    domEnv = installMockDom({
      search: `?url=${encodeURIComponent("https://target.test")}&mode=scan&scan_import=${encodeURIComponent(scanIdParam)}`,
    });
    domEnv.sessionStore.setItem(
      `qwen-ui-scan-handoff-${scanIdParam}`,
      JSON.stringify({ id: scanIdParam, tool: "nuclei", content: scrubbed, url: "https://target.test" })
    );
    installAssessmentDom(domEnv);
    setMemoryAuthToken("tok-w7-assess");

    let replayBaselineReceived = null;
    let queueRunCount = 0;
    let ingestPayload = null;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      if (url === "/api/state") return Response.json({ csrf_token: "csrf-w7-a" });
      if (url === "/api/assessment/catalog") return Response.json({ ok: true });
      if (url === "/api/assessment/openapi-parse") {
        return Response.json({
          servers: ["https://api.target.test"],
          endpoints: [
            { method: "GET", path: "/v1/users", sample_query: { page: "1" }, summary: "List" },
            { method: "POST", path: "/v1/users", sample_body: { name: "a" }, summary: "Create" },
          ],
        });
      }
      if (url === "/api/assessment/replay") {
        replayBaselineReceived = body.baseline || null;
        return Response.json({
          status: body.baseline ? 500 : 200,
          reason: body.baseline ? "Server Error" : "OK",
          elapsed_ms: 42,
          headers: { "content-type": "application/json", "x-req": "1" },
          body_preview: body.baseline ? '{"error":"boom"}' : '{"ok":true}',
          body_bytes: body.baseline ? 16 : 11,
          body_sha256: "abcdef1234567890",
          truncated: false,
          redirects: [{ hop: 1, status: 302, url: "https://target.test/r", location: "/final" }],
          diff: body.baseline
            ? {
                status_changed: true,
                header_changes: ["x-req: 1"],
                json_diff: { error: "added" },
                body_diff: "-{\"ok\":true}\n+{\"error\":\"boom\"}",
              }
            : null,
        });
      }
      if (url === "/api/assessment/run") {
        queueRunCount += 1;
        if (queueRunCount === 2) {
          return Response.json({ error: "Upstream 502" }, { status: 502 });
        }
        return Response.json({
          ok: true,
          requests: 1,
          findings: [],
          results: [{ scenario: "headers", status: "clear", detail: "ok" }],
        });
      }
      if (url === "/api/assessment/ingest-scan") {
        ingestPayload = body;
        return Response.json({
          tool: "nuclei",
          parsed_items: 1,
          skipped_out_of_scope: 0,
          findings: [
            {
              rule: "nuclei.cors-misconfig",
              title: "Permissive CORS",
              severity: "medium",
              evidence: "https://target.test/api",
              recommendation: "Restrict origins",
              owasp_api: "API8:2023",
              cwe: "CWE-942",
            },
          ],
        });
      }
      return Response.json({ ok: true });
    };

    const page = assessMod.initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await flushMicrotasks();

    // Handoff pre-filled scan textarea & asset was auto-created from ?url=
    assert.equal(domEnv.byId.get("assessment-scan-tool").value, "nuclei");
    assert.match(domEnv.byId.get("assessment-scan-content").value, /cors-misconfig/);
    assert.equal(domEnv.byId.get("assessment-scan-submit").disabled, false);

    // Submit scanner ingest -> records finding with source "scan"
    domEnv.byId.get("assessment-scan-form").dispatchEvent({ type: "submit", preventDefault() {} });
    await waitForCondition(() => domEnv.byId.get("assessment-findings").children.length === 1);
    assert.equal(ingestPayload.tool, "nuclei");
    assert.match(domEnv.byId.get("assessment-scan-message").textContent, /новых находок: 1/);

    // HTTP Repeater -> response, baseline save, second request diff, and 1-click "Добавить как находку"
    domEnv.byId.get("assessment-replay-url").value = "https://target.test/api";
    domEnv.byId.get("assessment-replay-redirects").checked = true;
    domEnv.byId.get("assessment-replay-form").dispatchEvent({ type: "submit", preventDefault() {} });
    await waitForCondition(() => !domEnv.byId.get("assessment-replay-result").hidden);
    assert.equal(replayBaselineReceived, null);
    assert.equal(domEnv.byId.get("assessment-replay-save-baseline").disabled, false);

    domEnv.byId.get("assessment-replay-save-baseline").click();
    assert.match(domEnv.byId.get("assessment-replay-baseline-status").textContent, /Baseline: HTTP 200/);

    domEnv.byId.get("assessment-replay-form").dispatchEvent({ type: "submit", preventDefault() {} });
    await waitForCondition(() => replayBaselineReceived?.status === 200);
    assert.match(domEnv.byId.get("assessment-replay-result").textContent, /Цепочка редиректов/);
    assert.match(domEnv.byId.get("assessment-replay-result").textContent, /статус изменён/);

    domEnv.byId.get("assessment-replay-add-finding").click();
    assert.equal(domEnv.byId.get("assessment-findings").children.length, 2);

    // OpenAPI multi-select -> queue + presets + queue failure status & "Повторить сбойные"
    domEnv.byId.get("assessment-openapi-spec").value = '{"openapi":"3.0.0","paths":{}}';
    domEnv.byId.get("assessment-openapi-parse").click();
    await waitForCondition(() => !domEnv.byId.get("assessment-openapi-results").hidden);
    domEnv.byId.get("assessment-openapi-select-all").click();
    domEnv.byId.get("assessment-openapi-add-queue").click();
    assert.equal(
      domEnv.byId.get("assessment-active-queue").value.trim(),
      "https://api.target.test/v1/users?page=1\nhttps://api.target.test/v1/users"
    );

    // Scenario preset apply -> checks headers + cors
    domEnv.byId.get("assessment-preset-apply").click();
    const hdrCb = { value: "headers", checked: true, disabled: false };
    // Ensure queue starts when delay=0 & at least 1 scenario checkbox exists in DOM
    const scenInput = domEnv.doc.createElement("input");
    scenInput.type = "checkbox";
    scenInput.name = "scenario";
    scenInput.value = "headers";
    scenInput.checked = true;
    domEnv.byId.get("assessment-active-fields").appendChild(scenInput);
    domEnv.byId.get("assessment-active-delay").value = "0";
    domEnv.byId.get("assessment-active-start-queue").click();
    await waitForCondition(() => domEnv.byId.get("assessment-active-retry-failed").disabled === false);
    const statusItems = domEnv.byId.get("assessment-active-queue-status").children;
    assert.equal(statusItems.length, 2);
    assert.match(statusItems[0].textContent, /готово/);
    assert.match(statusItems[1].textContent, /ошибка/);

    // Retry failed reruns only failed URL (call #3 succeeds)
    domEnv.byId.get("assessment-active-retry-failed").click();
    await waitForCondition(() => queueRunCount === 3 && domEnv.byId.get("assessment-active-retry-failed").disabled === true);
    assert.equal(domEnv.byId.get("assessment-active-queue").value.trim(), "https://api.target.test/v1/users");
    void hdrCb;
  });
});

describe("Wave 8 module decomposition and re-export parity", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(() => {
    resetTransportStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
  });

  it("preserves exact module re-export parity across split modules and runs handleBranchSession cleanly", async () => {
    const helpers = await import("../web/modules/assessment_helpers.js");
    const payloads = await import("../web/modules/assessment_payloads.js");
    const messages = await import("../web/modules/messages.js");
    const msgTools = await import("../web/modules/message_tools.js");
    const actions = await import("../web/modules/actions.js");
    const sessActions = await import("../web/modules/session_actions.js");

    for (const sym of [
      "buildActivePayload",
      "buildAccessPayload",
      "buildApiPayload",
      "buildReplayPayload",
      "detectScannerToolOutput",
      "redactScannerContentForHandoff",
      "sendAssessment",
      "sendAssessmentReplay",
      "sendScanIngest",
      "cancelAssessment",
      "fetchAssessmentCatalog",
      "fetchScopeDocument",
      "parseOpenApiSpecRequest",
    ]) {
      assert.equal(helpers[sym], payloads[sym], `Expected helper re-export parity for ${sym}`);
    }

    for (const sym of [
      "renderAssistantToolCalls",
      "parseAssessmentToolPayload",
      "renderAssessmentToolBody",
      "createToolMessageEntry",
    ]) {
      assert.equal(messages[sym], msgTools[sym], `Expected messages re-export parity for ${sym}`);
    }

    for (const sym of [
      "handleBranchSession",
      "handleChatExport",
      "handleDeleteSession",
      "handleExportSession",
      "handleLoadSession",
      "handleOpenSessionsModal",
      "handleRefreshSessions",
      "handleRenameSession",
      "handleSaveCurrentSession",
    ]) {
      assert.equal(actions[sym], sessActions[sym], `Expected actions re-export parity for ${sym}`);
    }

    const calls = [];
    setMemoryAuthToken("tok-w8");
    globalThis.fetch = async (url, init = {}) => {
      calls.push({ url, body: init.body ? JSON.parse(init.body) : null });
      if (url === "/api/auth/csrf") return Response.json({ csrf_token: "csrf-w8" });
      return Response.json({ ok: true, state_seq: 1, session: { active_session_id: "br-2" } });
    };
    const res = await actions.handleBranchSession({
      id: "s-orig",
      messageId: "m-2",
      index: 1,
      text: "edited text",
    });
    assert.equal(res.ok, true);
    const branchCall = calls.find((c) => c.url === "/api/sessions/branch");
    assert.deepEqual(branchCall?.body, {
      id: "s-orig",
      message_id: "m-2",
      index: 1,
      text: "edited text",
    });
  });
});
