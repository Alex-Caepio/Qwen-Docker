import {
  ACTIVE_SCENARIOS,
  API_CHECKS,
  ASSESSMENT_RESULT_STATUSES,
  CHECKS,
  DISALLOWED_CUSTOM_HEADERS,
  GET_ONLY_SCENARIOS,
  HTTP_METHODS,
  MAX_ASSETS,
  MAX_CHECKS,
  MAX_FINDINGS,
  MAX_OUTCOMES,
  MAX_REPORT_BYTES,
  MUTATING_HTTP_METHODS,
  RETEST_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  SOURCES,
  STATUSES,
  STORAGE_KEY,
  applyAssessmentCatalog,
  buildAccessPayload,
  buildActivePayload,
  buildApiPayload,
  buildAssessmentHandoffUrl,
  buildDiagnosticsDetailItems,
  buildFindingDedupKey,
  buildFindingRetestMeta,
  buildReplayPayload,
  cancelAssessment,
  checkedReport,
  detectScannerToolOutput,
  extractMethodFromRawRequest,
  extractUrlFromRawRequest,
  fetchAssessmentCatalog,
  fetchScopeDocument,
  filterAssessmentFindings,
  findMatchingAsset,
  formatAssessmentProgressText,
  formatDiagnosticsSummary,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  matchesFindingTextQuery,
  normalizeChatAssessmentEvent,
  normalizeTargetUrlForDedup,
  parseCustomHeadersInput,
  parseOpenApiSpecRequest,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
  readFileText,
  readJsonFile,
  redactScannerContentForHandoff,
  sanitizeCheckMethod,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeDiagnostics,
  sanitizeFindingTag,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
  sarifFindings,
  sendAssessment,
  sendAssessmentReplay,
  sendScanIngest,
  stripSecretsFromCustomHeaders,
  stripSecretsFromRawRequest,
} from "./modules/assessment_helpers.js";
import {
  addFindingsToReport,
  bindReportDraftActions,
  hasReportData,
  hydrateDeferredDraft,
  loadSavedDraft,
  persistDraftToSession,
  recordActiveCheckResult,
} from "./modules/assessment_draft.js";
import { bindOpenApiPanel, joinBaseAndPath, resolveEndpointUrl } from "./modules/assessment_openapi.js";
import { bindAssessmentRunner } from "./modules/assessment_queue.js";
import {
  buildComparisonRowElement,
  buildOutcomeRowElement,
  buildSpecSummaryElement,
  renderAssessmentReplayResult,
  renderAssessmentReportView,
  renderScopeViewerElements,
  syncApiCheckCheckboxesFromCatalog,
} from "./modules/assessment_renderers.js";
import { createAssessmentSyncController } from "./modules/assessment_sync.js";
import { consumeScanHandoff, initAuthToken, publishScanHandoff } from "./modules/transport.js";
import { initTheme, openConfirmDialog, openPromptDialog, toggleTheme } from "./modules/utils.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "./assessment_checks.js";

export {
  ACTIVE_SCENARIOS,
  API_CHECKS,
  ASSESSMENT_RESULT_STATUSES,
  CHECKS,
  DISALLOWED_CUSTOM_HEADERS,
  GET_ONLY_SCENARIOS,
  HTTP_METHODS,
  MAX_ASSETS,
  MAX_CHECKS,
  MAX_FINDINGS,
  MAX_OUTCOMES,
  MAX_REPORT_BYTES,
  MUTATING_HTTP_METHODS,
  RETEST_SCENARIOS,
  SEVERITIES,
  SEVERITY_BADGES,
  SOURCES,
  STATUSES,
  STORAGE_KEY,
  applyAssessmentCatalog,
  buildAccessPayload,
  buildActivePayload,
  buildApiPayload,
  buildAssessmentHandoffUrl,
  buildDiagnosticsDetailItems,
  buildFindingDedupKey,
  buildFindingRetestMeta,
  buildReplayPayload,
  cancelAssessment,
  checkedReport,
  consumeScanHandoff,
  detectScannerToolOutput,
  extractMethodFromRawRequest,
  extractUrlFromRawRequest,
  fetchAssessmentCatalog,
  fetchScopeDocument,
  filterAssessmentFindings,
  findMatchingAsset,
  formatAssessmentProgressText,
  formatDiagnosticsSummary,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  joinBaseAndPath,
  matchesFindingTextQuery,
  normalizeChatAssessmentEvent,
  normalizeTargetUrlForDedup,
  parseCustomHeadersInput,
  parseOpenApiSpecRequest,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
  publishScanHandoff,
  redactScannerContentForHandoff,
  resolveEndpointUrl,
  sanitizeCheckMethod,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeDiagnostics,
  sanitizeFindingTag,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
  sarifFindings,
  sendAssessment,
  sendAssessmentReplay,
  sendScanIngest,
};

const ROLE_PROFILE_LABELS = {
  admin: "Admin",
  user_a: "User A",
  user_b: "User B",
};

const CREDENTIAL_FIELD_GROUPS = {
  active: ["active-authorization", "active-cookie"],
  access: ["access-owner-auth", "access-owner-cookie", "access-other-auth", "access-other-cookie"],
  api: ["api-authorization", "api-cookie"],
  replay: ["replay-authorization", "replay-cookie"],
};

const RAW_CREDENTIAL_FIELDS = {
  active: ["active-raw"],
  access: ["access-raw"],
  api: ["api-raw"],
  replay: ["replay-raw"],
};

let activeAssessmentTeardown = null;

/**
 * Clean up active SSE connections and lifecycle event listeners for unit tests.
 */
export function teardownAssessmentPageForTest() {
  if (typeof activeAssessmentTeardown === "function") {
    activeAssessmentTeardown();
    activeAssessmentTeardown = null;
  }
}

/**
 * Initialize the standalone /assessment page UI, state draft, OpenAPI helper, runner, and live sync.
 * @param {{initAuth?: boolean, enableLiveSync?: boolean}} [opts]
 * @returns {{teardown: () => void, syncReady: Promise<void>}}
 */
export function initAssessmentPage({ initAuth = true, enableLiveSync = initAuth } = {}) {
  teardownAssessmentPageForTest();
  if (initAuth) {
    initAuthToken();
  }
  const dateFormat = new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" });

  const el = (name) => document.getElementById(`assessment-${name}`);
  const assetSelect = el("asset");
  const kindSelect = el("kind");
  const artifact = el("artifact");
  const reportFile = el("report-file");
  const sarifFile = el("sarif-file");
  const artifactFile = el("artifact-file");
  const openapiFile = el("openapi-file");
  const severityFilterEl = el("severity-filter");
  const owaspFilterEl = el("owasp-filter");
  const sourceFilterEl = el("source-filter");
  const statusFilterEl = el("status-filter");
  const searchFilterEl = el("search-filter");

  const initialDraft = loadSavedDraft({ enableLiveSync });
  let report = initialDraft.report;
  let assetId = initialDraft.assetId;
  let hasUnexportedChanges = initialDraft.hasUnexportedChanges;
  let pendingSavedDraft = initialDraft.pendingSavedDraft;
  const filters = {
    severity: "all",
    owasp: "all",
    source: "all",
    status: "all",
    query: "",
  };
  let artifactRevision = 0;
  let reportRevision = 0;
  let assessmentBusy = false;
  let retestFindingId = "";
  // Remember which forms the user edited, without copying their contents.
  const editedForms = new Set();
  for (const name of ["active", "access", "api"]) {
    el(`${name}-form`)?.addEventListener("input", () => editedForms.add(name));
  }

  // In-memory only credential role profiles (never stored in sessionStorage/localStorage).
  const roleProfiles = new Map([
    ["admin", { authorization: "", cookie: "" }],
    ["user_a", { authorization: "", cookie: "" }],
    ["user_b", { authorization: "", cookie: "" }],
  ]);
  let activeProfileRole = el("profile-role")?.value || "admin";

  function setBusyState(busy, submitButton = null) {
    assessmentBusy = Boolean(busy);
    if (el("busy-note")) el("busy-note").hidden = !assessmentBusy;
    if (submitButton) submitButton.disabled = assessmentBusy;
    for (const formName of ["active-form", "access-form", "api-form", "replay-form", "check-form", "finding-form"]) {
      const btn = el(formName)?.querySelector('button[type="submit"]');
      if (btn) btn.disabled = assessmentBusy;
    }
    if (el("replay-send")) el("replay-send").disabled = assessmentBusy;
    const startQueueBtn = el("active-start-queue");
    if (startQueueBtn) startQueueBtn.disabled = assessmentBusy;
    const hasAsset = report.assets.some((item) => item.id === assetId);
    if (el("import")) el("import").disabled = assessmentBusy || !hasAsset;
    if (el("import-chat")) el("import-chat").disabled = assessmentBusy;
    if (el("replay-add-finding")) el("replay-add-finding").disabled = assessmentBusy || !latestReplayResponse;
    if (el("scan-submit")) el("scan-submit").disabled = assessmentBusy || !hasAsset;
    const assetSelectEl = el("asset");
    if (assetSelectEl) assetSelectEl.disabled = assessmentBusy || !hasAsset;
    const renameAssetBtn = el("rename-asset");
    if (renameAssetBtn) renameAssetBtn.disabled = assessmentBusy || !hasAsset;
    const deleteAssetBtn = el("delete-asset");
    if (deleteAssetBtn) deleteAssetBtn.disabled = assessmentBusy || !hasAsset;
    const openReportBtn = el("open-report");
    if (openReportBtn) openReportBtn.disabled = assessmentBusy;
    const resetDraftBtn = el("reset-draft");
    if (resetDraftBtn) resetDraftBtn.disabled = assessmentBusy || !hasReportData(report);
    const findingsList = el("findings");
    if (findingsList) {
      for (const btn of findingsList.querySelectorAll("button, select")) {
        btn.disabled = assessmentBusy;
      }
    }
    const bulkDisabled = assessmentBusy || (findingsList?.children?.length || 0) === 0;
    if (el("bulk-status")) el("bulk-status").disabled = bulkDisabled;
    if (el("bulk-apply")) el("bulk-apply").disabled = bulkDisabled;
    if (el("bulk-delete")) el("bulk-delete").disabled = bulkDisabled;
  }

  function message(target, text = "", error = false) {
    const node = el(`${target}-message`);
    if (!node) return;
    // Keep live-region `role="status"` and `aria-live="polite"` stable instead of flipping roles with textContent.
    node.dataset.error = String(error);
    node.textContent = text;
  }

  if (initialDraft.loadError) {
    message("report", "Не удалось открыть сохранённый черновик. Можно открыть ранее скачанный отчёт.", true);
  }

  function persistSelection() {
    persistDraftToSession(report, assetId);
  }

  function save({ markUnexported = true } = {}) {
    reportRevision += 1;
    hasUnexportedChanges = markUnexported && hasReportData(report);
    if (!persistDraftToSession(report, assetId)) {
      message("report", "Не удалось сохранить черновик в браузере. Скачайте отчёт перед уходом со страницы.", true);
      return false;
    }
    return true;
  }

  function updateProfileStatus() {
    const statusEl = el("profiles-status");
    if (!statusEl) return;
    const summary = Object.entries(ROLE_PROFILE_LABELS)
      .map(([key, label]) => {
        const prof = roleProfiles.get(key);
        const hasCreds = Boolean(prof?.authorization || prof?.cookie);
        return `${label}: ${hasCreds ? "задан" : "пусто"}`;
      })
      .join(" · ");
    statusEl.textContent = summary;
  }

  function clearFormCredentials(scope = "all") {
    const scopes = scope === "all" ? Object.keys(CREDENTIAL_FIELD_GROUPS) : [scope];
    for (const groupName of scopes) {
      for (const name of CREDENTIAL_FIELD_GROUPS[groupName] || []) {
        const input = el(name);
        if (input) input.value = "";
      }
      for (const rawName of RAW_CREDENTIAL_FIELDS[groupName] || []) {
        const rawInput = el(rawName);
        if (rawInput && rawInput.value) {
          rawInput.value = stripSecretsFromRawRequest(rawInput.value);
        }
      }
      if (groupName === "api" || groupName === "replay") {
        const headersInput = el(groupName === "api" ? "api-headers" : "replay-headers");
        if (headersInput && headersInput.value) {
          headersInput.value = stripSecretsFromCustomHeaders(headersInput.value);
        }
      }
    }
  }

  function clearAllSecrets({ clearProfiles = true } = {}) {
    clearFormCredentials();
    if (clearProfiles) {
      for (const key of roleProfiles.keys()) {
        roleProfiles.set(key, { authorization: "", cookie: "" });
      }
      if (el("profile-auth")) el("profile-auth").value = "";
      if (el("profile-cookie")) el("profile-cookie").value = "";
      updateProfileStatus();
    }
  }

  function saveCurrentRoleProfile() {
    const roleSelect = el("profile-role");
    const role = roleSelect?.value || "admin";
    if (!roleProfiles.has(role)) return role;
    roleProfiles.set(role, {
      authorization: el("profile-auth")?.value || "",
      cookie: el("profile-cookie")?.value || "",
    });
    updateProfileStatus();
    return role;
  }

  function updateActiveMethodState() {
    const methodEl = el("active-method");
    if (!methodEl) return;
    const isGet = String(methodEl.value || "GET:query").startsWith("GET:");
    for (const input of el("active-form")?.querySelectorAll('input[name="scenario"]') || []) {
      input.disabled = !isGet && GET_ONLY_SCENARIOS.has(input.value);
      if (input.disabled) input.checked = false;
    }
  }

  function updateApiHints() {
    const hintsEl = el("api-hints");
    const apiForm = el("api-form");
    if (!hintsEl || !apiForm) return;
    const selected = [...apiForm.querySelectorAll('input[name="api-check"]:checked')].map((n) => n.value);
    const method = String(el("api-method")?.value || "GET").toUpperCase();
    const hints = [];
    const hasInlineCookie =
      Boolean(String(el("api-cookie")?.value || "").trim()) ||
      /^cookie:\s*\S/im.test(String(el("api-raw")?.value || ""));
    if (selected.includes("jwt_none") && hasInlineCookie) {
      hints.push("Для JWT-пробы очистите поле Cookie, чтобы исключить авторизацию через сессию.");
    }
    if (selected.includes("nosql_operator")) {
      hints.push("Для NoSQL-пробы укажите JSON-тело и путь к строковому полю (например filter.name).");
    }
    if (selected.includes("mass_assignment")) {
      hints.push("Для массового назначения укажите JSON-тело (и при необходимости URL чтения readback_url).");
    }
    if (selected.includes("ssrf_probe")) {
      hints.push("SSRF-проба проверяет заданный URL-параметр или поле JSON на разрешённых HTTP(S)-адресах (или в пределах SCOPE.md, если он задан; cloud metadata заблокированы).");
    }
    if (selected.includes("openapi_inventory")) {
      hints.push("OpenAPI-инвентаризация использует вставленную выше спецификацию или проверяет стандартные пути (/openapi.json).");
    }
    if (
      MUTATING_HTTP_METHODS.has(method) ||
      selected.includes("nosql_operator") ||
      selected.includes("mass_assignment")
    ) {
      hints.push(`Внимание: метод ${method} / выбранная проба может изменить состояние цели (при запуске через чат без Bypass Permissions потребуется подтверждение).`);
    }
    hintsEl.textContent = hints.join(" ");
  }

  function syncDelayInputs(sourceEl) {
    if (!sourceEl) return;
    const val = sourceEl.value;
    for (const id of ["active-delay", "access-delay", "api-delay"]) {
      const target = el(id);
      if (target && target !== sourceEl) target.value = val;
    }
  }

  function resolveDelayValue(preferredId) {
    const preferred = el(preferredId);
    if (preferred && String(preferred.value ?? "").trim() !== "") {
      return preferred.value;
    }
    return el("active-delay")?.value ?? "250";
  }

  function shouldClearSecretsAfterSuccess() {
    return Boolean(el("auto-clear-secrets")?.checked);
  }

  function selectAsset(next, { resetInputs = true } = {}) {
    assetId = next;
    // Background selection must leave the entire editor alone, including files and focus.
    if (!resetInputs) return;
    editedForms.clear();
    filters.severity = "all";
    filters.owasp = "all";
    filters.source = "all";
    filters.status = "all";
    filters.query = "";
    if (severityFilterEl) severityFilterEl.value = "all";
    if (owaspFilterEl) owaspFilterEl.value = "all";
    if (sourceFilterEl) sourceFilterEl.value = "all";
    if (statusFilterEl) statusFilterEl.value = "all";
    if (searchFilterEl) searchFilterEl.value = "";
    artifactRevision += 1;
    artifact.value = "";
    artifactFile.value = "";
    const selected = report.assets.find(({ id }) => id === next);
    const defaultUrl = /^https?:\/\//i.test(selected?.name || "") ? selected.name : "";
    el("active-url").value = defaultUrl;
    el("active-parameter").value = "";
    el("active-raw").value = "";
    el("active-body").value = "";
    if (el("active-url")) el("active-url").required = true;
    el("active-method").value = "GET:query";
    updateActiveMethodState();
    el("access-url").value = defaultUrl;
    if (el("access-url")) el("access-url").required = true;
    if (el("access-method")) el("access-method").value = "GET";
    if (el("access-other-url")) el("access-other-url").value = "";
    if (el("access-body")) el("access-body").value = "";
    if (el("access-raw")) el("access-raw").value = "";
    if (el("access-include-unauth")) el("access-include-unauth").checked = false;
    if (el("api-url")) el("api-url").value = defaultUrl;
    if (el("api-url")) el("api-url").required = true;
    if (el("api-method")) el("api-method").value = "GET";
    if (el("api-headers")) el("api-headers").value = "";
    if (el("api-raw")) el("api-raw").value = "";
    if (el("api-json-body")) el("api-json-body").value = "";
    if (el("api-field")) el("api-field").value = "";
    if (el("api-readback-url")) el("api-readback-url").value = "";
    clearFormCredentials();
    updateApiHints();
    el("finding-form").reset();
    el("manual").open = false;
    el("active-results").replaceChildren();
    el("access-results").replaceChildren();
    el("api-results")?.replaceChildren();
    for (const target of ["check", "manual", "import", "active", "access", "api", "sync", "replay", "scan"]) {
      message(target);
    }
  }

  function confirmDraftReplacement() {
    return openConfirmDialog({
      title: "Заменить заполненную форму?",
      message: "Несохранённые данные формы будут удалены.",
      cancelLabel: "Оставить черновик",
      confirmLabel: "Заменить",
      danger: true,
    });
  }

  function hasReportDraft() {
    const severity = el("finding-severity")?.value;
    return Boolean(editedForms.size || artifact.value || artifactFile.files?.length ||
      (severity && severity !== "medium") ||
      ["title", "evidence", "recommendation", "cwe", "owasp"].some(
        (key) => el(`finding-${key}`)?.value
      ));
  }

  async function handleRetestFinding(finding, formName) {
    if (assessmentBusy) return;
    const formEl = el(`${formName}-form`);
    const urlEl = el(`${formName}-url`);
    const hasInput = editedForms.has(formName) || ["raw", "body", "json-body", "headers", "readback-url"].some(
      (field) => el(`${formName}-${field}`)?.value
    );
    if (hasInput && !(await confirmDraftReplacement())) return;
    if (assessmentBusy || finding.assetId !== assetId || !report.findings.includes(finding)) return;
    const prep = prepareRetestForm({
      finding,
      urlEl,
      methodEl: el(`${formName}-method`),
      parameterEl: el("active-parameter"),
      fieldEl: el("api-field"),
      accessKindEl: el("access-kind"),
      otherUrlEl: el("access-other-url"),
      includeUnauthEl: el("access-include-unauth"),
      rawEl: el(`${formName}-raw`),
      bodyEl: formName === "api" ? null : el(`${formName}-body`),
      jsonBodyEl: formName === "api" ? el("api-json-body") : null,
      customHeadersEl: formName === "api" ? el("api-headers") : null,
      readbackUrlEl: formName === "api" ? el("api-readback-url") : null,
      formEl,
      busy: assessmentBusy,
    });
    if (!prep.ok) {
      if (prep.error) message(formName, prep.error, true);
      if (prep.reason === "invalid-url" && typeof urlEl?.reportValidity === "function") {
        urlEl.reportValidity();
      }
      urlEl?.focus?.();
      return;
    }
    editedForms.delete(formName);
    if (formName === "api") updateApiHints();
    if (typeof formEl.checkValidity === "function" && !formEl.checkValidity()) {
      formEl.reportValidity?.();
      return;
    }
    retestFindingId = finding.id;
    try {
      if (typeof formEl.requestSubmit === "function") {
        formEl.requestSubmit();
      } else if (typeof formEl.dispatchEvent === "function" && typeof Event === "function") {
        formEl.dispatchEvent(new Event("submit", { cancelable: true }));
      }
    } finally {
      retestFindingId = "";
    }
  }

  async function handleDeleteFinding(finding, rowIndex, deleteBtn) {
    if (assessmentBusy) return;
    const deleteOk = await openConfirmDialog({
      title: "Удалить находку?",
      message: `Удалить находку «${finding.title}»?`,
      confirmLabel: "Удалить",
      danger: true,
    });
    if (!deleteOk || assessmentBusy || finding.assetId !== assetId || !report.findings.includes(finding)) return;
    const findingsListEl = el("findings");
    const hadFocusInFindings =
      typeof document !== "undefined" &&
      (document.activeElement === deleteBtn || Boolean(findingsListEl?.contains?.(document.activeElement)));

    report.findings = report.findings.filter((item) => item.id !== finding.id);
    save();
    render();

    if (hadFocusInFindings && findingsListEl) {
      const rows = findingsListEl.children || [];
      if (rows.length > 0) {
        const nextRow = rows[Math.min(rowIndex, rows.length - 1)];
        const focusTarget =
          nextRow?.querySelector?.(".assessment-finding-delete, .assessment-retest-btn, select") ||
          nextRow;
        focusTarget?.focus?.();
      } else {
        const fallbackEl = el("findings-empty") || el("import");
        if (fallbackEl === el("findings-empty") && fallbackEl && !fallbackEl.hasAttribute?.("tabindex")) {
          fallbackEl.setAttribute?.("tabindex", "-1");
          fallbackEl.tabIndex = -1;
        }
        fallbackEl?.focus?.();
      }
    }
  }

  function render() {
    renderAssessmentReportView({
      el,
      dateFormat,
      report,
      assetId,
      filters,
      hasReportData: hasReportData(report),
      assessmentBusy,
      callbacks: {
        onStatusChange: (finding, nextStatus) => {
          if (assessmentBusy) return;
          finding.status = nextStatus;
          finding.updatedAt = new Date().toISOString();
          save();
          render();
          const findingsListEl = el("findings");
          if (findingsListEl) {
            for (const row of findingsListEl.children || []) {
              const titleText = row?.querySelector?.("h3, .assessment-finding-title")?.textContent || "";
              if (titleText && titleText === String(finding.title || finding.rule || "Находка")) {
                row.querySelector?.("select")?.focus?.();
                break;
              }
            }
          }
        },
        onDeleteFinding: handleDeleteFinding,
        onRetestFinding: handleRetestFinding,
      },
    });
  }

  function renderScopeViewer(scopeDoc) {
    renderScopeViewerElements(el, scopeDoc);
  }

  function parseInitialHandoffParams() {
    if (
      typeof window === "undefined" ||
      typeof window.location?.search !== "string" ||
      !window.location.search
    ) {
      return null;
    }
    const params = new URLSearchParams(window.location.search);
    if (!params.has("url") && !params.has("method") && !params.has("mode") && !params.has("scan_import")) {
      return null;
    }
    const rawUrl = params.get("url") || "";
    const rawMethod = params.get("method") || "";
    const rawMode = params.get("mode") || "";
    const rawScanImport = params.get("scan_import") || "";
    params.delete("url");
    params.delete("method");
    params.delete("mode");
    params.delete("scan_import");
    if (typeof window.history?.replaceState === "function") {
      const qs = params.toString();
      const pathname = window.location.pathname || "/assessment";
      const hash = window.location.hash || "";
      window.history.replaceState(null, "", `${pathname}${qs ? `?${qs}` : ""}${hash}`);
    }
    const cleanUrl = rawUrl.trim() ? sanitizeNonSecretUrl(rawUrl.trim()) : "";
    const upperMethod = rawMethod.trim().toUpperCase();
    const cleanMethod = HTTP_METHODS.includes(upperMethod) ? upperMethod : "";
    const lowerMode = rawMode.trim().toLowerCase();
    const scanImport = rawScanImport.trim();
    const panel =
      lowerMode === "access"
        ? "access"
        : lowerMode === "api"
          ? "api"
          : lowerMode === "replay"
            ? "replay"
            : "active";
    if (!cleanUrl && !cleanMethod && !lowerMode && !scanImport) return null;
    return { url: cleanUrl, method: cleanMethod, mode: lowerMode, panel, scanImport };
  }

  function applyHandoffPrefill(handoff) {
    if (!handoff) return;
    if (handoff.mode === "scan") {
      if (handoff.url && el("replay-url") && !el("replay-url").value.trim()) {
        el("replay-url").value = handoff.url;
      }
      return;
    }
    const panelName = handoff.panel || "active";
    if (handoff.url) {
      const urlEl = el(`${panelName}-url`);
      if (urlEl) {
        urlEl.value = handoff.url;
        if (panelName !== "replay") urlEl.required = true;
      }
    }
    if (handoff.method) {
      if (panelName === "active" && el("active-method")) {
        el("active-method").value =
          handoff.method === "GET"
            ? "GET:query"
            : handoff.method === "DELETE"
              ? "DELETE:query"
              : `${handoff.method}:form`;
        updateActiveMethodState();
      } else if (el(`${panelName}-method`)) {
        el(`${panelName}-method`).value = handoff.method;
      }
    }
    if (handoff.url || handoff.method) {
      updateApiHints();
      message(panelName, "Параметры запроса подставлены из перехода.");
    }
  }

  function updateProgressBanner(payload) {
    const wrap = el("progress-wrap");
    const textEl = el("progress-text");
    const barEl = el("progress-bar");
    if (!wrap || !textEl || !barEl) return;
    if (!payload || payload.finished || payload.cleared) {
      wrap.hidden = true;
      textEl.textContent = "";
      barEl.value = 0;
      barEl.max = 1;
      return;
    }
    const completed = Math.max(0, Number(payload.completed) || 0);
    const total = Math.max(0, Number(payload.total) || 0);
    const summary = payload.summary || formatAssessmentProgressText(payload, { includeMode: true });
    if (total > 0) {
      barEl.max = total;
      barEl.value = Math.min(completed, total);
    } else {
      barEl.max = 1;
      barEl.value = 0;
    }
    const sourcePrefix =
      payload.source === "chat"
        ? "Чат: "
        : runner?.isBusy?.()
          ? "Выполняется проверка: "
          : "Другая вкладка: ";
    textEl.textContent = `${sourcePrefix}${summary || "выполняется…"}`;
    wrap.hidden = false;
  }

  let syncCtrl = null;

  async function loadScopeViewer({ quiet = false } = {}) {
    if (!quiet) message("scope-viewer", "Загрузка SCOPE.md…");
    try {
      const scopeDoc = await fetchScopeDocument();
      if (syncCtrl?.isUnloading()) return;
      renderScopeViewer(scopeDoc);
      message("scope-viewer", "SCOPE.md обновлён.");
    } catch (error) {
      if (syncCtrl?.isUnloading()) return;
      message("scope-viewer", error.message, true);
      if (error?.status === 401 || error?.status === 403) syncCtrl?.handleAuthError(error.message);
    }
  }

  async function loadAssessmentCatalog() {
    try {
      const catalog = await fetchAssessmentCatalog();
      if (syncCtrl?.isUnloading()) return;
      if (catalog && typeof catalog === "object") {
        syncApiCheckCheckboxesFromCatalog(el, catalog);
      }
      if (pendingSavedDraft && reportRevision === 0 && !hasReportData(report)) {
        const hydrated = hydrateDeferredDraft(pendingSavedDraft);
        pendingSavedDraft = null;
        if (hydrated) {
          report = hydrated.report;
          assetId = hydrated.assetId;
          hasUnexportedChanges = hasReportData(report);
          selectAsset(assetId, { resetInputs: false });
          message("report");
          render();
        }
      } else {
        pendingSavedDraft = null;
      }
    } catch {
      pendingSavedDraft = null;
      /* keep built-in catalog defaults */
    }
  }

  function activePayload(url) {
    return buildActivePayload({
      url,
      methodValue: el("active-method").value,
      parameter: el("active-parameter").value,
      body: el("active-body").value,
      rawRequest: el("active-raw").value,
      scenarios: [...el("active-form").querySelectorAll('input[name="scenario"]:checked')].map((node) => node.value),
      authorization: el("active-authorization").value,
      cookie: el("active-cookie").value,
      delayMs: resolveDelayValue("active-delay"),
    });
  }

  function recordActive(payload, result, targetAssetId, targetReport, retestId = "") {
    if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) return;
    const recorded = recordActiveCheckResult(report, { payload, result, targetAssetId, retestId });
    if (targetAssetId === assetId) {
      const targetPanel = payload.mode === "access" ? "access" : payload.mode === "api" ? "api" : "active";
      const output = el(`${targetPanel}-results`);
      const resultItems = recorded.outcomes.map(buildOutcomeRowElement);
      if (payload.mode === "access" && recorded.comparison?.length) {
        resultItems.push(buildComparisonRowElement(recorded.comparison));
      }
      if (payload.mode === "api" && recorded.specSummary) {
        resultItems.push(buildSpecSummaryElement(recorded.specSummary));
      }
      output.replaceChildren(...resultItems);
      const limitNote = recorded.checksFull ? ` История проверок заполнена (${MAX_CHECKS}).` : "";
      message(
        targetPanel,
        `Запросов: ${recorded.reqCount}. Срабатываний: ${recorded.findingsCount}. Новых находок: ${recorded.added}.${limitNote}`,
        recorded.checksFull
      );
    }
    save();
    render();
  }

  const themeToggleBtn = el("theme-toggle");
  initTheme({ toggleBtn: themeToggleBtn });
  themeToggleBtn?.addEventListener("click", () => {
    toggleTheme({ toggleBtn: themeToggleBtn });
  });
  const onBeforeUnload = (event) => {
    if (!hasUnexportedChanges) return;
    event.preventDefault();
    event.returnValue = "";
  };
  window.addEventListener("beforeunload", onBeforeUnload);

  el("active-method").addEventListener("change", updateActiveMethodState);
  for (const delayId of ["active-delay", "access-delay", "api-delay"]) {
    const node = el(delayId);
    node?.addEventListener("input", () => syncDelayInputs(node));
    node?.addEventListener("change", () => syncDelayInputs(node));
  }

  el("profile-role")?.addEventListener("change", () => {
    const nextRole = el("profile-role").value;
    const prevRole = activeProfileRole;
    const prevSaved = roleProfiles.get(prevRole) || { authorization: "", cookie: "" };
    const curAuth = el("profile-auth")?.value || "";
    const curCookie = el("profile-cookie")?.value || "";
    let autoSavedPrefix = "";
    if (
      prevRole !== nextRole &&
      roleProfiles.has(prevRole) &&
      (curAuth !== prevSaved.authorization || curCookie !== prevSaved.cookie)
    ) {
      roleProfiles.set(prevRole, { authorization: curAuth, cookie: curCookie });
      updateProfileStatus();
      autoSavedPrefix = `Профиль ${ROLE_PROFILE_LABELS[prevRole] || prevRole} автоматически сохранён в памяти; `;
    }
    activeProfileRole = nextRole;
    const prof = roleProfiles.get(nextRole) || { authorization: "", cookie: "" };
    if (el("profile-auth")) el("profile-auth").value = prof.authorization;
    if (el("profile-cookie")) el("profile-cookie").value = prof.cookie;
    message(
      "profile",
      autoSavedPrefix
        ? `${autoSavedPrefix}выбран ${ROLE_PROFILE_LABELS[nextRole] || nextRole}.`
        : ""
    );
  });
  el("profile-save")?.addEventListener("click", () => {
    const role = saveCurrentRoleProfile();
    message("profile", `Профиль ${ROLE_PROFILE_LABELS[role] || role} сохранён только в памяти вкладки.`);
  });
  function applyRoleProfile(targets, labelSuffix) {
    const role = saveCurrentRoleProfile();
    const prof = roleProfiles.get(role) || { authorization: "", cookie: "" };
    for (const [authId, cookieId] of targets) {
      if (el(authId)) el(authId).value = prof.authorization;
      if (el(cookieId)) el(cookieId).value = prof.cookie;
    }
    updateApiHints();
    message("profile", `Профиль ${ROLE_PROFILE_LABELS[role] || role} ${labelSuffix}.`);
  }

  el("profile-apply-single")?.addEventListener("click", () => {
    applyRoleProfile(
      [
        ["active-authorization", "active-cookie"],
        ["api-authorization", "api-cookie"],
      ],
      "подставлен в HTTP и API проверки"
    );
  });
  el("profile-apply-owner")?.addEventListener("click", () => {
    applyRoleProfile([["access-owner-auth", "access-owner-cookie"]], "подставлен как владелец (Owner)");
  });
  el("profile-apply-other")?.addEventListener("click", () => {
    applyRoleProfile([["access-other-auth", "access-other-cookie"]], "подставлен как вторая запись (Other)");
  });
  el("clear-secrets")?.addEventListener("click", () => {
    clearAllSecrets({ clearProfiles: true });
    updateApiHints();
    message("profile", "Секреты форм и профили в памяти очищены.");
  });

  el("scope-viewer")?.addEventListener("toggle", () => {
    if (syncCtrl?.isUnloading()) return;
    if (el("scope-viewer").open) {
      void loadScopeViewer({ quiet: true });
    }
  });
  el("scope-refresh")?.addEventListener("click", () => {
    if (syncCtrl?.isUnloading()) return;
    void loadScopeViewer();
  });

  bindOpenApiPanel({
    el,
    openapiFile,
    maxSpecBytes: MAX_ARTIFACT_BYTES,
    getReport: () => report,
    getAssetId: () => assetId,
    isUnloading: () => Boolean(syncCtrl?.isUnloading()),
    message,
    handleAuthError: (msg) => syncCtrl?.handleAuthError(msg),
    updateActiveMethodState,
    updateApiHints,
  });

  el("api-form")?.addEventListener("change", updateApiHints);
  el("api-form")?.addEventListener("input", updateApiHints);

  const initialHandoff = parseInitialHandoffParams();
  if (initialHandoff?.url) {
    let matchedAsset = findMatchingAsset(report.assets, initialHandoff.url, assetId);
    if (!matchedAsset && report.assets.length < MAX_ASSETS) {
      let assetName = initialHandoff.url.slice(0, 160);
      try {
        assetName = new URL(initialHandoff.url).origin.slice(0, 160) || assetName;
      } catch {
        /* keep sliced url */
      }
      matchedAsset = report.assets.find((item) => item.name === assetName) || null;
      if (!matchedAsset) {
        matchedAsset = { id: crypto.randomUUID(), name: assetName, scope: "" };
        report.assets.push(matchedAsset);
      }
    }
    if (matchedAsset) {
      assetId = matchedAsset.id;
      persistSelection();
    }
  }

  selectAsset(assetId);
  applyHandoffPrefill(initialHandoff);
  updateProfileStatus();
  updateApiHints();
  render();

  el("asset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const name = el("asset-name").value.trim();
    const scope = el("asset-scope").value.trim();
    if (!name) return message("scope", "Укажите название актива.", true);
    if (report.assets.some((asset) => asset.name === name)) {
      return message("scope", "Актив с таким названием уже есть.", true);
    }
    if (report.assets.length >= MAX_ASSETS) {
      return message("scope", `Отчёт вмещает до ${MAX_ASSETS} активов.`, true);
    }
    if (hasReportDraft() && !(await confirmDraftReplacement())) return;
    const id = crypto.randomUUID();
    report.assets.push({ id, name, scope });
    selectAsset(id);
    form.reset();
    message("scope", "Актив добавлен и выбран.");
    save();
    render();
  });

  assetSelect.addEventListener("change", async () => {
    const next = assetSelect.value;
    assetSelect.value = assetId;
    if (assessmentBusy || next === assetId) return;
    if (hasReportDraft() && !(await confirmDraftReplacement())) return;
    if (assessmentBusy || !report.assets.some((item) => item.id === next)) return;
    selectAsset(next);
    message("scope");
    // Persist the active asset selection without advancing reportRevision so mid-read open-report is unaffected.
    persistSelection();
    render();
  });

  el("rename-asset").addEventListener("click", async () => {
    if (assessmentBusy) return;
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset) return;
    const raw = await openPromptDialog({
      title: "Переименовать актив",
      message: "Новое название или адрес актива:",
      defaultValue: asset.name,
      maxlength: 160,
      confirmLabel: "Сохранить",
    });
    if (raw === null || assessmentBusy || asset.id !== assetId) return;
    const nextName = raw.trim();
    if (!nextName) return message("scope", "Укажите название актива.", true);
    if (nextName.length > 160) return message("scope", "Название актива не должно превышать 160 символов.", true);
    if (report.assets.some((item) => item.id !== asset.id && item.name === nextName)) {
      return message("scope", "Актив с таким названием уже есть.", true);
    }
    const prevName = asset.name;
    asset.name = nextName;
    const nextUrl = /^https?:\/\//i.test(nextName) ? nextName : "";
    for (const urlFieldId of ["active-url", "access-url", "api-url", "replay-url"]) {
      const input = el(urlFieldId);
      if (input && (!input.value || input.value === prevName)) {
        input.value = nextUrl;
      }
    }
    message("scope", "Название актива обновлено.");
    save();
    render();
  });

  el("delete-asset").addEventListener("click", async () => {
    if (assessmentBusy) return;
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset) return;
    const deleteAssetOk = await openConfirmDialog({
      title: "Удалить актив?",
      message: `Удалить актив «${asset.name}» и все его находки и историю?`,
      confirmLabel: "Удалить актив",
      danger: true,
    });
    if (!deleteAssetOk || assessmentBusy || asset.id !== assetId) return;
    report.assets = report.assets.filter((item) => item.id !== asset.id);
    report.findings = report.findings.filter((item) => item.assetId !== asset.id);
    report.checks = report.checks.filter((item) => item.assetId !== asset.id);
    selectAsset(report.assets[0]?.id || "");
    message("scope", "Актив удалён.");
    save();
    render();
  });

  severityFilterEl?.addEventListener("change", () => {
    filters.severity = severityFilterEl.value || "all";
    render();
  });
  owaspFilterEl?.addEventListener("change", () => {
    filters.owasp = owaspFilterEl.value || "all";
    render();
  });
  sourceFilterEl?.addEventListener("change", () => {
    filters.source = sourceFilterEl.value || "all";
    render();
  });
  statusFilterEl?.addEventListener("change", () => {
    filters.status = statusFilterEl.value || "all";
    render();
  });
  const handleSearchFilterInput = () => {
    filters.query = searchFilterEl?.value || "";
    render();
  };
  searchFilterEl?.addEventListener("input", handleSearchFilterInput);
  searchFilterEl?.addEventListener("search", handleSearchFilterInput);

  el("bulk-apply")?.addEventListener("click", () => {
    if (assessmentBusy || !assetId) return;
    const nextStatus = el("bulk-status")?.value || "open";
    if (!Object.hasOwn(STATUSES, nextStatus)) return;
    const targets = filterAssessmentFindings(report.findings, assetId, filters);
    if (!targets.length) return;
    const nowIso = new Date().toISOString();
    let updated = 0;
    for (const item of targets) {
      if (item.status !== nextStatus) {
        item.status = nextStatus;
        item.updatedAt = nowIso;
        updated += 1;
      }
    }
    if (updated > 0) save();
    render();
    message("report", `Статус «${STATUSES[nextStatus]}» применён к ${targets.length} видимым находкам.`);
  });

  el("bulk-delete")?.addEventListener("click", async () => {
    if (assessmentBusy || !assetId) return;
    const targets = filterAssessmentFindings(report.findings, assetId, filters);
    if (!targets.length) return;
    const bulkDeleteOk = await openConfirmDialog({
      title: "Удалить видимые находки?",
      message: `Удалить все видимые находки (${targets.length})?`,
      confirmLabel: "Удалить",
      danger: true,
    });
    if (!bulkDeleteOk || assessmentBusy || targets[0].assetId !== assetId) return;
    const targetIds = new Set(targets.map((item) => item.id));
    report.findings = report.findings.filter((item) => !targetIds.has(item.id));
    save();
    render();
    message("report", `Удалено видимых находок: ${targets.length}.`);
    const findingsListEl = el("findings");
    const firstRow = findingsListEl?.children?.[0];
    const fallbackEl =
      firstRow?.querySelector?.(".assessment-finding-delete, .assessment-retest-btn, select") ||
      firstRow ||
      el("findings-empty") ||
      el("import");
    if (fallbackEl === el("findings-empty") && fallbackEl && !fallbackEl.hasAttribute?.("tabindex")) {
      fallbackEl.setAttribute?.("tabindex", "-1");
      fallbackEl.tabIndex = -1;
    }
    fallbackEl?.focus?.();
  });

  function inferDefaultScheme(panelName) {
    const curUrl = el(`${panelName}-url`)?.value?.trim() || "";
    if (/^http:\/\//i.test(curUrl)) return "http";
    const asset = report.assets.find((item) => item.id === assetId);
    if (/^http:\/\//i.test(asset?.name || "")) return "http";
    return "https";
  }

  function syncRawRequestOverrides(panelName, { fillUrlIfEmpty = true } = {}) {
    const rawEl = el(`${panelName}-raw`);
    const urlEl = el(`${panelName}-url`);
    if (!rawEl) return;
    const raw = rawEl.value || "";
    const method = extractMethodFromRawRequest(raw);
    if (panelName === "active") {
      if (method && el("active-method")) {
        const isJson = /^content-type:\s*application\/json\b/im.test(raw);
        const nextVal =
          method === "GET"
            ? "GET:query"
            : method === "DELETE"
              ? isJson
                ? "DELETE:json"
                : "DELETE:query"
              : `${method}:${isJson ? "json" : "form"}`;
        el("active-method").value = nextVal;
        updateActiveMethodState();
      }
    } else if (panelName === "api") {
      if (method && el("api-method")) {
        el("api-method").value = method;
      }
      updateApiHints();
    } else if (panelName === "access") {
      if (method && el("access-method")) {
        el("access-method").value = method;
      }
    } else if (panelName === "replay") {
      if (method && el("replay-method")) {
        el("replay-method").value = method;
      }
    }
    const rawUrl = extractUrlFromRawRequest(raw, { defaultScheme: inferDefaultScheme(panelName) });
    if (urlEl) {
      if (fillUrlIfEmpty && rawUrl && !urlEl.value.trim()) {
        urlEl.value = rawUrl;
      }
      if (panelName !== "replay") {
        urlEl.required = !(raw.trim() && (urlEl.value.trim() || rawUrl));
      }
    }
  }

  for (const panelName of ["active", "access", "api", "replay"]) {
    el(`${panelName}-raw`)?.addEventListener("input", () => syncRawRequestOverrides(panelName));
    el(`${panelName}-raw`)?.addEventListener("change", () => syncRawRequestOverrides(panelName));
    el(`${panelName}-url`)?.addEventListener("input", () =>
      syncRawRequestOverrides(panelName, { fillUrlIfEmpty: false })
    );
  }

  const runner = bindAssessmentRunner({
    el,
    getReport: () => report,
    getAssetId: () => assetId,
    isUnloading: () => Boolean(syncCtrl?.isUnloading()),
    getBusy: () => assessmentBusy,
    setBusyState,
    message,
    recordActive,
    shouldClearSecretsAfterSuccess,
    clearFormCredentials,
    handleAuthError: (msg) => syncCtrl?.handleAuthError(msg),
    buildActivePayload: activePayload,
    onClearRaw: () => syncRawRequestOverrides("active", { fillUrlIfEmpty: false }),
    onRunEnd: () => updateProgressBanner({ cleared: true }),
  });

  // Tab-memory scenario presets for active checks
  const scenarioPresets = new Map([
    [
      "Пассивный аудит (headers + cors)",
      { method: "GET:query", delay: "250", scenarios: ["headers", "cors"] },
    ],
    [
      "Инъекции (reflection + sql + template)",
      { method: "GET:query", delay: "250", scenarios: ["reflection", "sql_error", "template"] },
    ],
    [
      "Полный активный прогон",
      {
        method: "GET:query",
        delay: "300",
        scenarios: ["headers", "cors", "reflection", "redirect", "sql_error", "header_injection", "template", "trace"],
      },
    ],
  ]);
  const renderPresets = () => {
    const sel = el("preset-select");
    if (!sel) return;
    const names = [...scenarioPresets.keys()];
    sel.replaceChildren(...names.map((name) => new Option(name, name)));
    if (el("preset-apply")) el("preset-apply").disabled = names.length === 0;
    if (el("preset-delete")) el("preset-delete").disabled = names.length === 0;
  };
  renderPresets();
  el("preset-apply")?.addEventListener("click", () => {
    const presetName = el("preset-select")?.value || "";
    const preset = scenarioPresets.get(presetName);
    if (!preset) return;
    if (el("active-method") && preset.method) {
      el("active-method").value = preset.method;
      updateActiveMethodState();
    }
    if (el("active-delay") && preset.delay !== undefined) {
      el("active-delay").value = preset.delay;
      syncDelayInputs(el("active-delay"));
    }
    const want = new Set(preset.scenarios || []);
    for (const cb of el("active-form")?.querySelectorAll('input[name="scenario"]') || []) {
      cb.checked = !cb.disabled && want.has(cb.value);
    }
    message("active", `Применён пресет «${presetName}».`);
  });
  el("preset-save")?.addEventListener("click", () => {
    const nameInput = el("preset-name");
    const name = String(nameInput?.value || "").trim().slice(0, 64);
    if (!name) return message("active", "Укажите название пресета сценариев.", true);
    const selectedScenarios = [
      ...(el("active-form")?.querySelectorAll('input[name="scenario"]:checked') || []),
    ].map((node) => node.value);
    if (!selectedScenarios.length) {
      return message("active", "Выберите сценарии для сохранения пресета.", true);
    }
    scenarioPresets.set(name, {
      method: el("active-method")?.value || "GET:query",
      delay: resolveDelayValue("active-delay"),
      scenarios: selectedScenarios,
    });
    renderPresets();
    if (el("preset-select")) el("preset-select").value = name;
    if (nameInput) nameInput.value = "";
    message("active", `Пресет «${name}» сохранён в памяти вкладки.`);
  });
  el("preset-delete")?.addEventListener("click", () => {
    const sel = el("preset-select");
    const name = sel?.value || "";
    if (!name || !scenarioPresets.has(name)) return;
    scenarioPresets.delete(name);
    renderPresets();
    message("active", `Пресет «${name}» удалён.`);
  });

  // HTTP Repeater & Baseline Diff
  let latestReplayResponse = null;
  let latestReplayRequest = null;
  let replayBaseline = null;
  const syncReplayControls = () => {
    const hasResp = Boolean(latestReplayResponse && typeof latestReplayResponse === "object");
    if (el("replay-save-baseline")) el("replay-save-baseline").disabled = !hasResp;
    if (el("replay-add-finding")) el("replay-add-finding").disabled = assessmentBusy || !hasResp;
    const statusBadge = el("replay-baseline-status");
    if (statusBadge) {
      if (replayBaseline) {
        statusBadge.className = "badge badge-cyan";
        statusBadge.textContent = `Baseline: HTTP ${replayBaseline.status || "—"} · ${String(replayBaseline.body_preview || "").length} симв.`;
      } else {
        statusBadge.className = "badge badge-neutral";
        statusBadge.textContent = "Baseline не задан";
      }
    }
    if (el("replay-clear-baseline")) el("replay-clear-baseline").hidden = !replayBaseline;
  };
  syncReplayControls();

  el("replay-use-profile")?.addEventListener("click", () => {
    applyRoleProfile([["replay-authorization", "replay-cookie"]], "подставлен в HTTP Repeater");
  });
  el("replay-save-baseline")?.addEventListener("click", () => {
    if (!latestReplayResponse) return;
    replayBaseline = {
      status: Number(latestReplayResponse.status) || 0,
      headers: latestReplayResponse.headers || {},
      body_preview: String(latestReplayResponse.body_preview || ""),
    };
    syncReplayControls();
    message("replay", "Текущий ответ зафиксирован как Baseline.");
  });
  el("replay-clear-baseline")?.addEventListener("click", () => {
    replayBaseline = null;
    syncReplayControls();
    message("replay", "Baseline сброшен.");
  });
  el("replay-add-finding")?.addEventListener("click", () => {
    if (assessmentBusy || !latestReplayResponse || !latestReplayRequest) return;
    let targetAssetId = assetId;
    const cleanUrl = sanitizeNonSecretUrl(latestReplayRequest.url || "") || "target";
    if (!targetAssetId) {
      let matched = findMatchingAsset(report.assets, cleanUrl, "");
      if (!matched && report.assets.length < MAX_ASSETS) {
        let originName = cleanUrl.slice(0, 160) || "HTTP Repeater";
        try {
          originName = new URL(cleanUrl).origin.slice(0, 160) || originName;
        } catch {
          /* keep fallback */
        }
        matched = { id: crypto.randomUUID(), name: originName, scope: "" };
        report.assets.push(matched);
      }
      if (!matched) {
        return message("replay", "Добавьте или выберите актив для сохранения находки.", true);
      }
      selectAsset(matched.id, { resetInputs: false });
      targetAssetId = matched.id;
    }
    let pathLabel = cleanUrl;
    try {
      pathLabel = new URL(cleanUrl).pathname || "/";
    } catch {
      /* keep raw fallback */
    }
    const statusNum = Number(latestReplayResponse.status) || 0;
    const methodLabel = String(latestReplayRequest.method || "GET").toUpperCase();
    const snippet = String(latestReplayResponse.body_preview || "").slice(0, 400);
    const diffSummary = latestReplayResponse.diff
      ? `\nDiff: status_changed=${Boolean(latestReplayResponse.diff.status_changed)}`
      : "";
    const added = addFindingsToReport(
      report,
      [
        {
          rule: "MANUAL",
          title: `HTTP Repeater: ${methodLabel} ${pathLabel} -> HTTP ${statusNum || "—"}`.slice(0, 180),
          severity: latestReplayResponse.diff?.status_changed ? "medium" : statusNum >= 500 ? "medium" : "info",
          evidence: `Запрос: ${methodLabel} ${cleanUrl}\nСтатус: HTTP ${statusNum} ${latestReplayResponse.reason || ""}${diffSummary}\nФрагмент ответа:\n${snippet}`.slice(0, 1400),
          recommendation: "Проверьте поведение эндпоинта и при необходимости оформите детали проверки.",
        },
      ],
      targetAssetId,
      "manual"
    );
    if (added > 0) {
      save();
      render();
      message("replay", "Находка добавлена в выбранный актив.");
    } else {
      message("replay", "Такая находка уже есть в выбранном активе.");
    }
  });
  el("replay-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading() || assessmentBusy) return;
    syncRawRequestOverrides("replay");
    let payload;
    try {
      payload = buildReplayPayload({
        method: el("replay-method")?.value || "GET",
        url: el("replay-url")?.value || "",
        rawRequest: el("replay-raw")?.value || "",
        customHeaders: el("replay-headers")?.value || "",
        body: el("replay-body")?.value || "",
        authorization: el("replay-authorization")?.value || "",
        cookie: el("replay-cookie")?.value || "",
        inspectRedirects: Boolean(el("replay-redirects")?.checked),
        baseline: replayBaseline,
      });
    } catch (error) {
      return message("replay", error.message, true);
    }
    const submitBtn = el("replay-send");
    setBusyState(true, submitBtn);
    message("replay", "Отправка запроса…");
    try {
      const res = await sendAssessmentReplay(payload);
      latestReplayResponse = res;
      latestReplayRequest = payload;
      renderAssessmentReplayResult(el("replay-result"), res);
      syncReplayControls();
      if (shouldClearSecretsAfterSuccess()) {
        clearFormCredentials("replay");
      }
      message("replay", `Ответ получен: HTTP ${res?.status ?? "—"} (${Math.round(Number(res?.elapsed_ms) || 0)} мс).`);
    } catch (error) {
      message("replay", error.message, true);
      if (error?.status === 401 || error?.status === 403) syncCtrl?.handleAuthError(error.message);
    } finally {
      setBusyState(false, submitBtn);
    }
  });

  // Scanner Output Import (nuclei / ffuf / httpx)
  el("scan-file")?.addEventListener("change", async () => {
    const fileInput = el("scan-file");
    const file = fileInput?.files?.[0];
    if (fileInput) fileInput.value = "";
    if (!file) return;
    try {
      const text = await readFileText(file, MAX_ARTIFACT_BYTES);
      if (el("scan-content")) el("scan-content").value = text;
      message("scan", "Файл вывода сканера загружен. Нажмите «Импортировать вывод сканера».");
    } catch (error) {
      message("scan", error.message, true);
    }
  });
  el("scan-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading() || !assetId || assessmentBusy) return;
    const content = el("scan-content")?.value || "";
    if (!content.trim()) {
      return message("scan", "Вставьте вывод сканера (JSON/JSONL) или выберите файл.", true);
    }
    if (utf8ByteLength(content) > MAX_ARTIFACT_BYTES) {
      return message("scan", "Максимальный размер вывода сканера — 512 КиБ.", true);
    }
    const tool = el("scan-tool")?.value || "auto";
    const submitBtn = el("scan-submit");
    setBusyState(true, submitBtn);
    message("scan", "Разбор вывода сканера…");
    try {
      const res = await sendScanIngest({ tool, content, assetId });
      const items = Array.isArray(res?.findings) ? res.findings : [];
      const added = addFindingsToReport(report, items, assetId, "scan");
      const parsedCount = Number.isInteger(res?.parsed_items) ? res.parsed_items : items.length;
      const skippedCount = Number.isInteger(res?.skipped_out_of_scope) ? res.skipped_out_of_scope : 0;
      if (report.checks.length < MAX_CHECKS) {
        report.checks.push({
          assetId,
          kind: "scan",
          at: new Date().toISOString(),
          count: parsedCount,
          summary: `Сканер (${res?.tool || tool}): записей ${parsedCount}, находок ${added}${skippedCount ? `, вне области ${skippedCount}` : ""}`.slice(0, 300),
        });
      }
      save();
      render();
      message(
        "scan",
        `Инструмент: ${res?.tool || tool}. Записей: ${parsedCount}, новых находок: ${added}${skippedCount ? `, пропущено вне SCOPE: ${skippedCount}` : ""}.`
      );
    } catch (error) {
      message("scan", error.message, true);
      if (error?.status === 401 || error?.status === 403) syncCtrl?.handleAuthError(error.message);
    } finally {
      setBusyState(false, submitBtn);
    }
  });
  if (initialHandoff?.scanImport) {
    void (async () => {
      const handoff = await consumeScanHandoff(initialHandoff.scanImport);
      if (!handoff || syncCtrl?.isUnloading()) return;
      if (el("scan-tool") && ["auto", "nuclei", "ffuf", "httpx"].includes(handoff.tool)) {
        el("scan-tool").value = handoff.tool;
      }
      if (el("scan-content")) el("scan-content").value = handoff.content || "";
      message("scan", "Вывод сканера загружен из чата. Выберите актив и нажмите «Импортировать вывод сканера».");
    })();
  }

  el("active-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading()) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    syncRawRequestOverrides("active");
    await runner.runSingle({
      panelName: "active",
      formEl: event.currentTarget,
      cancelBtn: el("active-cancel"),
      busyMessage: "Проверка выполняется…",
      credentialScope: "active",
      retestId,
      buildPayload: () => activePayload(el("active-url").value.trim()),
      validatePayload: (payload) => {
        if (!payload.scenarios.length) {
          message("active", "Выберите хотя бы один сценарий.", true);
          return false;
        }
        return true;
      },
    });
  });

  el("access-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading()) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    syncRawRequestOverrides("access");
    await runner.runSingle({
      panelName: "access",
      formEl: event.currentTarget,
      cancelBtn: el("access-cancel"),
      busyMessage: "Сравнение выполняется…",
      credentialScope: "access",
      retestId,
      buildPayload: () =>
        buildAccessPayload({
          accessKind: el("access-kind").value,
          requestMethod: el("access-method")?.value || "GET",
          url: el("access-url").value.trim(),
          otherUrl: el("access-other-url")?.value.trim() || "",
          body: el("access-body")?.value || "",
          rawRequest: el("access-raw")?.value || "",
          includeUnauth: Boolean(el("access-include-unauth")?.checked),
          owner: { authorization: el("access-owner-auth").value, cookie: el("access-owner-cookie").value },
          other: { authorization: el("access-other-auth").value, cookie: el("access-other-cookie").value },
          delayMs: resolveDelayValue("access-delay"),
        }),
    });
  });

  el("api-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading()) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    syncRawRequestOverrides("api");
    await runner.runSingle({
      panelName: "api",
      formEl: event.currentTarget,
      cancelBtn: el("api-cancel"),
      busyMessage: "API-проверки выполняются…",
      credentialScope: "api",
      retestId,
      buildPayload: () =>
        buildApiPayload({
          url: el("api-url").value.trim(),
          requestMethod: el("api-method")?.value || "GET",
          checks: [...el("api-form").querySelectorAll('input[name="api-check"]:checked')].map((node) => node.value),
          authorization: el("api-authorization").value,
          cookie: el("api-cookie").value,
          customHeaders: el("api-headers")?.value || "",
          rawRequest: el("api-raw")?.value || "",
          jsonBody: el("api-json-body").value,
          field: el("api-field").value.trim(),
          readbackUrl: el("api-readback-url").value.trim(),
          openapiSpec: el("openapi-spec")?.value || "",
          delayMs: resolveDelayValue("api-delay"),
        }),
      validatePayload: (payload) => {
        if (!payload.checks.length) {
          message("api", "Выберите хотя бы один API-сценарий.", true);
          return false;
        }
        return true;
      },
    });
  });

  kindSelect.addEventListener("change", () => {
    artifactRevision += 1;
    artifactFile.value = "";
    message("check");
    render();
  });
  artifact.addEventListener("input", () => {
    artifactRevision += 1;
  });

  artifactFile.addEventListener("change", async () => {
    const file = artifactFile.files[0];
    artifactFile.value = "";
    if (!file) return;
    const revision = ++artifactRevision;
    try {
      const content = await readFileText(file, MAX_ARTIFACT_BYTES);
      if (revision !== artifactRevision) return;
      artifact.value = content;
      message("check", "Файл загружен. Нажмите «Проверить».");
    } catch (error) {
      if (revision === artifactRevision) message("check", error.message, true);
    }
  });

  el("check-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (assessmentBusy || !assetId) return;
    const kind = kindSelect.value;
    try {
      if (utf8ByteLength(artifact.value) > MAX_ARTIFACT_BYTES) {
        throw new Error("Максимальный размер материала — 512 КиБ.");
      }
      if (report.checks.length >= MAX_CHECKS) throw new Error(`Отчёт вмещает до ${MAX_CHECKS} проверок.`);
      const items = runAssessmentChecks(kind, artifact.value);
      if (items.length > MAX_FINDINGS) throw new Error(`Одна проверка может добавить до ${MAX_FINDINGS} находок.`);
      const added = addFindingsToReport(report, items, assetId, kind);
      report.checks.push({ assetId, kind, at: new Date().toISOString(), count: items.length });
      message("check", `Срабатываний: ${items.length}. Новых находок: ${added}.`);
      save();
      render();
    } catch (error) {
      message("check", error.message, true);
    }
  });

  el("finding-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (assessmentBusy || !assetId) return;
    const title = el("finding-title").value.trim();
    const evidence = el("finding-evidence").value.trim();
    if (!title || !evidence) return message("manual", "Укажите название и доказательство.", true);
    try {
      const owaspApi = sanitizeFindingTag(el("finding-owasp")?.value || "", 48);
      const cwe = sanitizeFindingTag(el("finding-cwe")?.value || "", 48);
      const added = addFindingsToReport(
        report,
        [
          {
            rule: "MANUAL",
            title,
            evidence,
            severity: el("finding-severity").value,
            recommendation: el("finding-recommendation").value.trim(),
            ...(owaspApi ? { owasp_api: owaspApi } : {}),
            ...(cwe ? { cwe } : {}),
          },
        ],
        assetId,
        "manual"
      );
      if (added > 0) {
        event.currentTarget.reset();
        save();
        render();
      }
      message("manual", added ? "Находка сохранена." : "Такая находка уже есть.");
    } catch (error) {
      message("manual", error.message, true);
    }
  });

  bindReportDraftActions({
    el,
    reportFile,
    sarifFile,
    getReport: () => report,
    setReport: (nextReport) => {
      report = nextReport;
    },
    getAssetId: () => assetId,
    getReportRevision: () => reportRevision,
    hasUnexported: () => hasUnexportedChanges,
    clearUnexported: () => {
      hasUnexportedChanges = false;
    },
    selectAsset,
    save,
    render,
    message,
    clearAllSecrets,
    isBusy: () => assessmentBusy,
  });

  syncCtrl = createAssessmentSyncController({
    el,
    enableLiveSync,
    getReport: () => report,
    getAssetId: () => assetId,
    selectAsset,
    addFindings: (items, targetAssetId, source) => addFindingsToReport(report, items, targetAssetId, source),
    save,
    render,
    message,
    loadAssessmentCatalog,
    loadScopeViewer,
    renderScopeViewer,
    isBusy: () => runner.isBusy(),
    onProgress: updateProgressBanner,
  });

  el("import-chat")?.addEventListener("click", () => {
    void syncCtrl?.importChatAssessments?.();
  });

  const teardown = () => {
    syncCtrl.cleanup();
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("beforeunload", onBeforeUnload);
    }
  };

  activeAssessmentTeardown = teardown;

  return { teardown, syncReady: syncCtrl.syncReady };
}

if (typeof document !== "undefined") {
  initAssessmentPage();
}
