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
  buildDiagnosticsDetailItems,
  buildFindingDedupKey,
  buildFindingRetestMeta,
  cancelAssessment,
  checkedReport,
  extractMethodFromRawRequest,
  fetchAssessmentCatalog,
  fetchScopeDocument,
  findMatchingAsset,
  formatDiagnosticsSummary,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  normalizeChatAssessmentEvent,
  normalizeTargetUrlForDedup,
  parseCustomHeadersInput,
  parseOpenApiSpecRequest,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
  readFileText,
  readJsonFile,
  sanitizeCheckMethod,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeDiagnostics,
  sanitizeFindingTag,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
  sarifFindings,
  sendAssessment,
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
  renderAssessmentReportView,
  renderScopeViewerElements,
  syncApiCheckCheckboxesFromCatalog,
} from "./modules/assessment_renderers.js";
import { createAssessmentSyncController } from "./modules/assessment_sync.js";
import { initAuthToken } from "./modules/transport.js";
import { initTheme, toggleTheme } from "./modules/utils.js";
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
  buildDiagnosticsDetailItems,
  buildFindingDedupKey,
  buildFindingRetestMeta,
  cancelAssessment,
  checkedReport,
  extractMethodFromRawRequest,
  fetchAssessmentCatalog,
  fetchScopeDocument,
  findMatchingAsset,
  formatDiagnosticsSummary,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  joinBaseAndPath,
  normalizeChatAssessmentEvent,
  normalizeTargetUrlForDedup,
  parseCustomHeadersInput,
  parseOpenApiSpecRequest,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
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
};

const RAW_CREDENTIAL_FIELDS = {
  active: ["active-raw"],
  access: ["access-raw"],
  api: ["api-raw"],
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
  };
  let artifactRevision = 0;
  let reportRevision = 0;
  let assessmentBusy = false;
  let retestFindingId = "";

  // In-memory only credential role profiles (never stored in sessionStorage/localStorage).
  const roleProfiles = new Map([
    ["admin", { authorization: "", cookie: "" }],
    ["user_a", { authorization: "", cookie: "" }],
    ["user_b", { authorization: "", cookie: "" }],
  ]);

  function setBusyState(busy, submitButton = null) {
    assessmentBusy = Boolean(busy);
    if (submitButton) submitButton.disabled = assessmentBusy;
    for (const formName of ["active-form", "access-form", "api-form"]) {
      const btn = el(formName)?.querySelector('button[type="submit"]');
      if (btn) btn.disabled = assessmentBusy;
    }
    const startQueueBtn = el("active-start-queue");
    if (startQueueBtn) startQueueBtn.disabled = assessmentBusy;
    const findingsList = el("findings");
    if (findingsList) {
      for (const btn of findingsList.querySelectorAll(".assessment-retest-btn")) {
        btn.disabled = assessmentBusy;
      }
    }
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
      if (groupName === "api") {
        const headersInput = el("api-headers");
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
    if (selected.includes("jwt_none") && String(el("api-cookie")?.value || "").trim()) {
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
    filters.severity = "all";
    filters.owasp = "all";
    filters.source = "all";
    filters.status = "all";
    if (severityFilterEl) severityFilterEl.value = "all";
    if (owaspFilterEl) owaspFilterEl.value = "all";
    if (sourceFilterEl) sourceFilterEl.value = "all";
    if (statusFilterEl) statusFilterEl.value = "all";
    artifactRevision += 1;
    artifact.value = "";
    artifactFile.value = "";
    const selected = report.assets.find(({ id }) => id === next);
    const defaultUrl = /^https?:\/\//i.test(selected?.name || "") ? selected.name : "";
    if (resetInputs) {
      el("active-url").value = defaultUrl;
      el("active-parameter").value = "";
      el("active-raw").value = "";
      el("active-body").value = "";
      el("active-method").value = "GET:query";
      updateActiveMethodState();
      el("access-url").value = defaultUrl;
      if (el("access-method")) el("access-method").value = "GET";
      if (el("access-other-url")) el("access-other-url").value = "";
      if (el("access-body")) el("access-body").value = "";
      if (el("access-raw")) el("access-raw").value = "";
      if (el("access-include-unauth")) el("access-include-unauth").checked = false;
      if (el("api-url")) el("api-url").value = defaultUrl;
      if (el("api-method")) el("api-method").value = "GET";
      if (el("api-headers")) el("api-headers").value = "";
      if (el("api-raw")) el("api-raw").value = "";
      if (el("api-json-body")) el("api-json-body").value = "";
      if (el("api-field")) el("api-field").value = "";
      if (el("api-readback-url")) el("api-readback-url").value = "";
      clearFormCredentials();
      updateApiHints();
    }
    el("finding-form").reset();
    el("manual").open = false;
    el("active-results").replaceChildren();
    el("access-results").replaceChildren();
    el("api-results")?.replaceChildren();
    for (const target of ["check", "manual", "import", "active", "access", "api", "sync"]) message(target);
  }

  function handleRetestFinding(finding, formName) {
    const formEl = el(`${formName}-form`);
    const urlEl = el(`${formName}-url`);
    const prep = prepareRetestForm({
      finding,
      urlEl,
      methodEl: el(`${formName}-method`),
      parameterEl: el("active-parameter"),
      fieldEl: el("api-field"),
      accessKindEl: el("access-kind"),
      otherUrlEl: el("access-other-url"),
      includeUnauthEl: el("access-include-unauth"),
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

  function handleDeleteFinding(finding, rowIndex, deleteBtn) {
    if (
      typeof window.confirm === "function" &&
      !window.confirm(`Удалить находку «${finding.title}»?`)
    ) {
      return;
    }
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
          finding.status = nextStatus;
          finding.updatedAt = new Date().toISOString();
          save();
        },
        onDeleteFinding: handleDeleteFinding,
        onRetestFinding: handleRetestFinding,
      },
    });
  }

  function renderScopeViewer(scopeDoc) {
    renderScopeViewerElements(el, scopeDoc);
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
          selectAsset(assetId);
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
    const prof = roleProfiles.get(el("profile-role").value) || { authorization: "", cookie: "" };
    if (el("profile-auth")) el("profile-auth").value = prof.authorization;
    if (el("profile-cookie")) el("profile-cookie").value = prof.cookie;
    message("profile");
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

  selectAsset(assetId);
  updateProfileStatus();
  updateApiHints();
  render();

  el("asset-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const name = el("asset-name").value.trim();
    const scope = el("asset-scope").value.trim();
    if (!name) return message("scope", "Укажите название актива.", true);
    if (report.assets.some((asset) => asset.name === name)) {
      return message("scope", "Актив с таким названием уже есть.", true);
    }
    if (report.assets.length >= MAX_ASSETS) {
      return message("scope", `Отчёт вмещает до ${MAX_ASSETS} активов.`, true);
    }
    const id = crypto.randomUUID();
    report.assets.push({ id, name, scope });
    selectAsset(id);
    event.currentTarget.reset();
    message("scope", "Актив добавлен и выбран.");
    save();
    render();
  });

  assetSelect.addEventListener("change", () => {
    selectAsset(assetSelect.value);
    message("scope");
    // Persist the active asset selection without advancing reportRevision so mid-read open-report is unaffected.
    persistSelection();
    render();
  });

  el("rename-asset").addEventListener("click", () => {
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset || typeof window.prompt !== "function") return;
    const raw = window.prompt("Новое название или адрес актива:", asset.name);
    if (raw === null) return;
    const nextName = raw.trim();
    if (!nextName) return message("scope", "Укажите название актива.", true);
    if (nextName.length > 160) return message("scope", "Название актива не должно превышать 160 символов.", true);
    if (report.assets.some((item) => item.id !== asset.id && item.name === nextName)) {
      return message("scope", "Актив с таким названием уже есть.", true);
    }
    const prevName = asset.name;
    asset.name = nextName;
    const nextUrl = /^https?:\/\//i.test(nextName) ? nextName : "";
    for (const urlFieldId of ["active-url", "access-url", "api-url"]) {
      const input = el(urlFieldId);
      if (input && (!input.value || input.value === prevName)) {
        input.value = nextUrl;
      }
    }
    message("scope", "Название актива обновлено.");
    save();
    render();
  });

  el("delete-asset").addEventListener("click", () => {
    const asset = report.assets.find((item) => item.id === assetId);
    if (!asset) return;
    if (
      typeof window.confirm === "function" &&
      !window.confirm(`Удалить актив «${asset.name}» и все его находки и историю?`)
    ) {
      return;
    }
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

  el("active-raw").addEventListener("change", () => {
    const raw = el("active-raw").value;
    if (!raw) return;
    const method = extractMethodFromRawRequest(raw);
    if (!method) return;
    const isJson = /^content-type:\s*application\/json\b/im.test(raw);
    const nextVal =
      method === "GET"
        ? "GET:query"
        : method === "DELETE"
          ? isJson
            ? "DELETE:json"
            : "DELETE:query"
          : `${method}:${isJson ? "json" : "form"}`;
    const methodEl = el("active-method");
    if (methodEl) {
      methodEl.value = nextVal;
      updateActiveMethodState();
    }
  });
  el("api-raw")?.addEventListener("change", () => {
    const method = extractMethodFromRawRequest(el("api-raw").value);
    if (method && el("api-method")) {
      el("api-method").value = method;
      updateApiHints();
    }
  });
  el("access-raw")?.addEventListener("change", () => {
    const method = extractMethodFromRawRequest(el("access-raw").value);
    if (method && el("access-method")) {
      el("access-method").value = method;
    }
  });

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
  });

  el("active-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (syncCtrl?.isUnloading()) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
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
    if (!assetId) return;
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
    if (!assetId) return;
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
