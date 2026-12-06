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
  SSE_CONNECT_TIMEOUT_MS,
  SSE_HEARTBEAT_TIMEOUT_MS,
  SSE_TRANSIENT_BACKOFF_MS,
} from "./modules/constants.js";
import {
  buildApiHeaders,
  captureCsrfToken,
  clearAuthTokens,
  getAuthToken,
  initAuthToken,
  isCookielessMode,
  openFetchSseConnection,
  readJsonResponse,
  requestAuthTokenFromTabs,
  setCookielessMode,
  setMemoryAuthToken,
  subscribeTabAssessmentEvents,
  verifyCookieRejection,
} from "./modules/transport.js";
import { initTheme, toggleTheme } from "./modules/utils.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "./assessment_checks.js";
import { toHtml, toSarif } from "./assessment_exports.js";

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
  normalizeChatAssessmentEvent,
  normalizeTargetUrlForDedup,
  parseCustomHeadersInput,
  parseOpenApiSpecRequest,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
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

let activeAssessmentTeardown = null;

export function teardownAssessmentPageForTest() {
  if (typeof activeAssessmentTeardown === "function") {
    activeAssessmentTeardown();
    activeAssessmentTeardown = null;
  }
}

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
  let report = { version: 1, assets: [], findings: [], checks: [] };
  let assetId = "";
  let severityFilter = "all";
  let owaspFilter = "all";
  let sourceFilter = "all";
  let statusFilter = "all";
  let artifactRevision = 0;
  let reportRevision = 0;
  let hasUnexportedChanges = false;
  let activeQueue = null;
  let activeSingleRun = null;
  let assessmentBusy = false;
  let retestFindingId = "";
  let openapiEndpoints = [];
  let openapiServers = [];
  let openapiParseInFlight = false;
  let pendingSavedDraft = null;

  // In-memory only credential role profiles (never stored in sessionStorage/localStorage).
  const roleProfiles = new Map([
    ["admin", { authorization: "", cookie: "" }],
    ["user_a", { authorization: "", cookie: "" }],
    ["user_b", { authorization: "", cookie: "" }],
  ]);

  function hasReportData() {
    return report.assets.length > 0 || report.findings.length > 0 || report.checks.length > 0;
  }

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
    node.textContent = text;
    node.dataset.error = String(error);
    node.setAttribute("role", error ? "alert" : "status");
  }

  function save({ markUnexported = true } = {}) {
    reportRevision += 1;
    hasUnexportedChanges = markUnexported && hasReportData();
    try {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ report, assetId }));
    } catch {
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
        const present = Boolean(prof?.authorization || prof?.cookie);
        return `${label}: ${present ? "задан" : "пусто"}`;
      })
      .join(" · ");
    statusEl.textContent = summary;
  }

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
      hints.push("SSRF-проба проверяет заданный URL-параметр или поле JSON строго на адресах из SCOPE.md.");
    }
    if (selected.includes("openapi_inventory")) {
      hints.push("OpenAPI-инвентаризация использует вставленную выше спецификацию или проверяет стандартные пути (/openapi.json).");
    }
    if (
      MUTATING_HTTP_METHODS.has(method) ||
      selected.includes("nosql_operator") ||
      selected.includes("mass_assignment")
    ) {
      hints.push(`Метод ${method} / изменяющая проба требует точного URL в разделе «Разрешённые изменения» SCOPE.md.`);
    }
    hintsEl.textContent = hints.join(" ");
  }

  function syncDelayInputs(sourceEl) {
    if (!sourceEl) return;
    const val = sourceEl.value;
    for (const id of ["active-delay", "access-delay", "api-delay"]) {
      const target = el(id);
      if (target && target !== sourceEl) {
        target.value = val;
      }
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
    severityFilter = "all";
    owaspFilter = "all";
    sourceFilter = "all";
    statusFilter = "all";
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

  function buildDiagnosticsDetailsElement(diag) {
    const items = buildDiagnosticsDetailItems(diag);
    if (!items.length) return null;
    const details = document.createElement("details");
    details.className = "assessment-diag-details";
    const summaryEl = document.createElement("summary");
    const summaryText = formatDiagnosticsSummary(diag);
    summaryEl.textContent = summaryText ? `Диагностика: ${summaryText}` : "Диагностика";
    const grid = document.createElement("dl");
    grid.className = "assessment-diag-grid";
    for (const entry of items) {
      const dt = document.createElement("dt");
      dt.textContent = entry.label;
      const dd = document.createElement("dd");
      if (entry.mono) dd.className = "mono";
      dd.textContent = entry.value;
      grid.append(dt, dd);
    }
    details.append(summaryEl, grid);
    return details;
  }

  function buildOutcomeRowElement(result) {
    const item = document.createElement("li");
    item.className = "assessment-outcome-item";
    const head = document.createElement("div");
    head.className = "assessment-outcome-head";

    const scenarioSpan = document.createElement("span");
    scenarioSpan.textContent = `${ACTIVE_SCENARIOS[result.scenario] || result.scenario}: `;
    const statusMeta = getAssessmentResultStatusMeta(result.status);
    const statusBadge = document.createElement("span");
    statusBadge.className = `badge ${statusMeta.badgeCls}`;
    statusBadge.textContent = statusMeta.label;
    head.append(scenarioSpan, statusBadge);

    if (result.detail) {
      const detailSpan = document.createElement("span");
      detailSpan.className = "assessment-outcome-detail";
      detailSpan.textContent = ` · ${result.detail}`;
      head.append(detailSpan);
    }
    if (result.diagnostics?.owasp_api) {
      const owaspBadge = document.createElement("span");
      owaspBadge.className = "badge badge-cyan mono";
      owaspBadge.textContent = result.diagnostics.owasp_api;
      head.append(" ", owaspBadge);
    }
    if (result.diagnostics?.cwe) {
      const cweBadge = document.createElement("span");
      cweBadge.className = "badge badge-neutral mono";
      cweBadge.textContent = result.diagnostics.cwe;
      head.append(" ", cweBadge);
    }
    item.append(head);

    const diagEl = buildDiagnosticsDetailsElement(result.diagnostics);
    if (diagEl) item.append(diagEl);
    return item;
  }

  function buildComparisonRowElement(comparison) {
    const cmpRow = document.createElement("li");
    cmpRow.className = "assessment-outcome-item";
    const summaryEl = document.createElement("div");
    summaryEl.className = "assessment-outcome-detail";
    summaryEl.textContent = `Сводка сравнения: ${comparison
      .map((item, idx) => `${item.role || `Запись ${idx + 1}`} HTTP ${item.status ?? "—"} (${item.bytes ?? "—"} Б)`)
      .join(" · ")}`;
    cmpRow.append(summaryEl);

    const details = document.createElement("details");
    details.className = "assessment-diag-details";
    const sumEl = document.createElement("summary");
    sumEl.textContent = `Таблица сравнения ответов (${comparison.length})`;
    const wrap = document.createElement("div");
    wrap.className = "assessment-cmp-wrap";
    const table = document.createElement("table");
    table.className = "assessment-cmp-table";
    const thead = document.createElement("thead");
    const headTr = document.createElement("tr");
    for (const label of ["Роль", "Метод", "URL", "HTTP", "Байт", "SHA-256"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headTr.append(th);
    }
    thead.append(headTr);
    const tbody = document.createElement("tbody");
    comparison.forEach((entry, idx) => {
      const tr = document.createElement("tr");
      const roleTd = document.createElement("td");
      roleTd.textContent = entry.role || `Запись ${idx + 1}`;
      const methodTd = document.createElement("td");
      methodTd.className = "mono";
      methodTd.textContent = entry.method || "—";
      const urlTd = document.createElement("td");
      urlTd.className = "mono";
      urlTd.textContent = entry.url || "—";
      const statusTd = document.createElement("td");
      statusTd.className = "mono";
      statusTd.textContent = Number.isInteger(entry.status) ? String(entry.status) : "—";
      const bytesTd = document.createElement("td");
      bytesTd.className = "mono";
      bytesTd.textContent = Number.isInteger(entry.bytes) ? String(entry.bytes) : "—";
      const shaTd = document.createElement("td");
      shaTd.className = "mono";
      if (entry.sha256) {
        shaTd.textContent = entry.sha256.slice(0, 12);
        shaTd.title = entry.sha256;
      } else {
        shaTd.textContent = "—";
      }
      tr.append(roleTd, methodTd, urlTd, statusTd, bytesTd, shaTd);
      tbody.append(tr);
    });
    table.append(thead, tbody);
    wrap.append(table);
    details.append(sumEl, wrap);
    cmpRow.append(details);
    return cmpRow;
  }

  function buildSpecSummaryElement(specSummary) {
    const specRow = document.createElement("li");
    specRow.className = "assessment-outcome-item";
    const summaryEl = document.createElement("div");
    summaryEl.className = "assessment-outcome-detail";
    summaryEl.textContent = formatSpecSummaryText(specSummary);
    specRow.append(summaryEl);

    const extraRows = [];
    if (specSummary.format) extraRows.push({ label: "Формат", value: specSummary.format, mono: true });
    if (specSummary.spec_version) extraRows.push({ label: "Версия схемы", value: specSummary.spec_version, mono: true });
    if (Number.isInteger(specSummary.path_count)) {
      extraRows.push({ label: "Путей", value: String(specSummary.path_count), mono: true });
    }
    if (Array.isArray(specSummary.version_prefixes) && specSummary.version_prefixes.length) {
      extraRows.push({ label: "Префиксы версий", value: specSummary.version_prefixes.join(", "), mono: true });
    }
    if (Array.isArray(specSummary.server_urls) && specSummary.server_urls.length) {
      extraRows.push({ label: "Серверы", value: specSummary.server_urls.join(", "), mono: true });
    }
    if (extraRows.length) {
      const details = document.createElement("details");
      details.className = "assessment-diag-details";
      const sumEl = document.createElement("summary");
      sumEl.textContent = "Детали OpenAPI";
      const grid = document.createElement("dl");
      grid.className = "assessment-diag-grid";
      for (const entry of extraRows) {
        const dt = document.createElement("dt");
        dt.textContent = entry.label;
        const dd = document.createElement("dd");
        if (entry.mono) dd.className = "mono";
        dd.textContent = entry.value;
        grid.append(dt, dd);
      }
      details.append(sumEl, grid);
      specRow.append(details);
    }
    return specRow;
  }

  function render() {
    const asset = report.assets.find((item) => item.id === assetId);
    assetSelect.replaceChildren(...report.assets.map(({ name, id }) => new Option(name, id)));
    if (!asset) assetSelect.append(new Option("Нет активов", ""));
    assetSelect.value = assetId;
    assetSelect.disabled = !asset;
    el("rename-asset").disabled = !asset;
    el("delete-asset").disabled = !asset;
    el("scope-note").hidden = !asset?.scope;
    el("scope-note").textContent = asset?.scope || "";
    el("check-fields").disabled = !asset;
    el("active-fields").disabled = !asset;
    el("access-fields").disabled = !asset;
    if (el("api-fields")) el("api-fields").disabled = !asset;
    el("manual").hidden = !asset;
    el("import").disabled = !asset;
    el("export").disabled = !hasReportData();
    el("export-sarif").disabled = !hasReportData();
    el("export-html").disabled = !hasReportData();
    el("reset-draft").disabled = !hasReportData();
    el("format").textContent = CHECKS[kindSelect.value][1];

    const allFindings = report.findings.filter((item) => item.assetId === assetId);
    const severityOrder = Object.keys(SEVERITIES);
    allFindings.sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

    const counts = Object.fromEntries(severityOrder.map((sev) => [sev, 0]));
    for (const item of allFindings) {
      if (Object.hasOwn(counts, item.severity)) counts[item.severity] += 1;
    }
    const summaryBadges = severityOrder
      .filter((sev) => counts[sev] > 0)
      .map((sev) => {
        const badge = document.createElement("span");
        badge.className = SEVERITY_BADGES[sev];
        badge.textContent = `${SEVERITIES[sev]}: ${counts[sev]}`;
        return badge;
      });
    el("severity-summary").replaceChildren(...summaryBadges);
    el("severity-bar").hidden = allFindings.length === 0;
    if (severityFilterEl) severityFilterEl.value = severityFilter;
    if (owaspFilterEl) {
      const owaspTags = [...new Set(allFindings.map((item) => item.owasp_api).filter(Boolean))].sort((a, b) => {
        const na = Number((a.match(/^API(\d+)/i) || [])[1] || 999);
        const nb = Number((b.match(/^API(\d+)/i) || [])[1] || 999);
        return na !== nb ? na - nb : a.localeCompare(b);
      });
      if (owaspFilter !== "all" && !owaspTags.includes(owaspFilter)) {
        owaspFilter = "all";
      }
      owaspFilterEl.replaceChildren(
        new Option("Все", "all"),
        ...owaspTags.map((tag) => new Option(tag, tag))
      );
      owaspFilterEl.value = owaspFilter;
    }
    if (sourceFilterEl) sourceFilterEl.value = sourceFilter;
    if (statusFilterEl) statusFilterEl.value = statusFilter;

    const visibleFindings = allFindings.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) return false;
      if (owaspFilter !== "all" && item.owasp_api !== owaspFilter) return false;
      if (sourceFilter !== "all" && item.source !== sourceFilter) return false;
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
      return true;
    });

    el("findings").replaceChildren(...visibleFindings.map(findingRow));
    el("findings-empty").hidden = visibleFindings.length > 0;
    const hasActiveFilters =
      severityFilter !== "all" ||
      owaspFilter !== "all" ||
      sourceFilter !== "all" ||
      statusFilter !== "all";
    el("findings-empty").textContent = !asset
      ? "Сначала добавьте актив."
      : allFindings.length === 0
        ? "Находок пока нет."
        : hasActiveFilters
          ? "По выбранным фильтрам находок нет."
          : "Находок пока нет.";

    const checks = report.checks.filter((item) => item.assetId === assetId).reverse();
    el("history").replaceChildren(...checks.map(({ kind, count, at, summary, outcomes = [], method, comparison, spec_summary }) => {
      const row = document.createElement("li");
      row.className = "assessment-outcome-item";
      const head = document.createElement("div");
      head.className = "assessment-history-head";
      head.textContent = `${dateFormat.format(new Date(at))} · ${CHECKS[kind][0]}${method ? ` · ${method}` : ""} · Срабатываний: ${count}${summary ? ` · ${summary}` : ""}`;
      row.append(head);

      const hasSubRows =
        outcomes.length > 0 ||
        (Array.isArray(comparison) && comparison.length > 0) ||
        Boolean(spec_summary);
      if (hasSubRows) {
        const details = document.createElement("ul");
        details.className = "assessment-outcome-list";
        for (const result of outcomes) {
          details.append(buildOutcomeRowElement(result));
        }
        if (Array.isArray(comparison) && comparison.length) {
          details.append(buildComparisonRowElement(comparison));
        }
        if (spec_summary && typeof spec_summary === "object") {
          details.append(buildSpecSummaryElement(spec_summary));
        }
        row.append(details);
      }
      return row;
    }));
    el("history-empty").hidden = checks.length > 0;
  }

  function findingRow(finding) {
    const row = document.createElement("li");
    const title = document.createElement("h3");
    title.textContent = finding.title;
    const tagStrip = document.createElement("div");
    tagStrip.className = "assessment-tag-strip";
    const sevBadge = document.createElement("span");
    sevBadge.className = SEVERITY_BADGES[finding.severity] || "badge badge-neutral";
    sevBadge.textContent = SEVERITIES[finding.severity] || finding.severity;
    tagStrip.append(sevBadge);
    if (finding.owasp_api) {
      const owaspBadge = document.createElement("span");
      owaspBadge.className = "badge badge-cyan mono";
      owaspBadge.textContent = finding.owasp_api;
      tagStrip.append(" ", owaspBadge);
    }
    if (finding.cwe) {
      const cweBadge = document.createElement("span");
      cweBadge.className = "badge badge-neutral mono";
      cweBadge.textContent = finding.cwe;
      tagStrip.append(" ", cweBadge);
    }
    const metadata = document.createElement("p");
    const targetBits = [
      finding.method || "",
      finding.target_url || "",
      finding.field ? `поле ${finding.field}` : "",
    ].filter(Boolean);
    metadata.textContent = `${SEVERITIES[finding.severity]} · ${SOURCES[finding.source]} · ${finding.rule}${
      targetBits.length ? ` · ${targetBits.join(" ")}` : ""
    }`;
    const evidence = document.createElement("p");
    evidence.className = "assessment-finding-evidence";
    evidence.textContent = finding.evidence;
    const recommendation = document.createElement("p");
    recommendation.textContent = finding.recommendation;
    recommendation.hidden = !finding.recommendation;

    const controls = document.createElement("div");
    controls.className = "assessment-actions assessment-finding-controls";

    const label = document.createElement("label");
    label.className = "assessment-actions assessment-finding-status";
    label.textContent = "Повторная проверка";
    const status = document.createElement("select");
    status.className = "select-input";
    status.setAttribute("aria-label", `Повторная проверка: ${finding.title}`);
    status.append(...Object.entries(STATUSES).map(([value, name]) => new Option(name, value)));
    status.value = finding.status;
    status.addEventListener("change", () => {
      finding.status = status.value;
      finding.updatedAt = new Date().toISOString();
      save();
    });
    label.append(status);

    const deleteBtn = document.createElement("button");
    deleteBtn.type = "button";
    deleteBtn.className = "btn btn-danger-outline btn-xs";
    deleteBtn.textContent = "Удалить";
    deleteBtn.setAttribute("aria-label", `Удалить находку: ${finding.title}`);
    deleteBtn.addEventListener("click", () => {
      if (
        typeof window.confirm === "function" &&
        !window.confirm(`Удалить находку «${finding.title}»?`)
      ) {
        return;
      }
      report.findings = report.findings.filter((item) => item.id !== finding.id);
      save();
      render();
    });

    const retestScenario = finding.source === "active" ? getRetestScenario(finding.rule) : "";
    if (retestScenario) {
      const isApi = String(finding.rule || "").startsWith("api.");
      const isAccess = !isApi && retestScenario === "access";
      const formName = isApi ? "api" : isAccess ? "access" : "active";
      const retest = document.createElement("button");
      retest.type = "button";
      retest.className = "btn btn-secondary btn-xs assessment-retest-btn";
      retest.textContent = "Повторить на текущем URL";
      retest.disabled = assessmentBusy;
      retest.addEventListener("click", () => {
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
        if (isApi) updateApiHints();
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
      });
      controls.append(retest);
    }
    controls.append(label, deleteBtn);
    row.append(title, tagStrip, metadata, evidence, recommendation, controls);
    return row;
  }

  function addFindings(items, targetAssetId, source, payload = null) {
    if (!Array.isArray(items) || items.length === 0) return 0;
    const known = new Set(
      report.findings.filter((item) => item.assetId === targetAssetId).map(buildFindingDedupKey)
    );
    const additions = [];
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const rule =
        String(item.rule || (source === "active" ? "active.chat" : "MANUAL")).trim().slice(0, 160) ||
        "UNKNOWN";
      const severity = Object.hasOwn(SEVERITIES, item.severity) ? item.severity : "info";
      const title = String(item.title || rule).trim().slice(0, 180) || rule;
      const evidence = String(item.evidence || title).trim().slice(0, 1400) || title;
      const recommendation =
        typeof item.recommendation === "string" ? item.recommendation.trim().slice(0, 800) : "";
      const meta =
        source === "active"
          ? buildFindingRetestMeta(item, payload)
          : buildFindingRetestMeta(item, null);
      const owaspApi = sanitizeFindingTag(item?.owasp_api, 48);
      const cwe = sanitizeFindingTag(item?.cwe, 48);
      const record = {
        rule,
        severity,
        title,
        evidence,
        recommendation,
        ...meta,
        ...(owaspApi ? { owasp_api: owaspApi } : {}),
        ...(cwe ? { cwe } : {}),
        assetId: targetAssetId,
        source,
      };
      const key = buildFindingDedupKey(record);
      if (known.has(key)) continue;
      known.add(key);
      additions.push({ ...record, id: crypto.randomUUID(), status: "open", updatedAt: new Date().toISOString() });
    }
    if (report.findings.length + additions.length > MAX_FINDINGS) {
      throw new Error(`Отчёт вмещает до ${MAX_FINDINGS} находок.`);
    }
    report.findings.push(...additions);
    return additions.length;
  }

  function renderScopeViewer(scopeDoc) {
    const content = typeof scopeDoc?.content === "string" ? scopeDoc.content : "";
    const parsed = parseScopeSections(content);
    const fillList = (listEl, entries) => {
      if (!listEl) return;
      if (!entries.length) {
        const li = document.createElement("li");
        li.textContent = "Нет записей";
        listEl.replaceChildren(li);
        return;
      }
      listEl.replaceChildren(
        ...entries.map((entry) => {
          const li = document.createElement("li");
          li.textContent = entry;
          return li;
        })
      );
    };
    fillList(el("scope-targets"), parsed.targets);
    fillList(el("scope-mutations"), parsed.mutations);
    fillList(el("scope-private"), parsed.privateIps);
    if (el("scope-private-wrap")) {
      el("scope-private-wrap").hidden = parsed.privateIps.length === 0;
    }
    if (el("scope-raw")) {
      el("scope-raw").textContent = content.trim() ? content : "(файл SCOPE.md пуст)";
    }
    if (el("scope-dirty-hint")) {
      el("scope-dirty-hint").hidden = !scopeDoc?.dirty_since_session;
    }
  }

  async function loadScopeViewer({ quiet = false } = {}) {
    if (!quiet) message("scope-viewer", "Загрузка SCOPE.md…");
    try {
      const scopeDoc = await fetchScopeDocument();
      if (sseUnloading) return;
      renderScopeViewer(scopeDoc);
      message("scope-viewer", "SCOPE.md обновлён.");
    } catch (error) {
      if (sseUnloading) return;
      message("scope-viewer", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    }
  }

  function syncApiCheckCheckboxesFromCatalog(catalog) {
    const apiChecks = catalog?.api?.checks;
    const labels = catalog?.api?.labels || {};
    const container = el("api-checks-box") || el("api-form")?.querySelector("fieldset");
    if (!Array.isArray(apiChecks) || !container) return;
    const existing = new Set(
      [...container.querySelectorAll('input[name="api-check"]')].map((n) => n.value)
    );
    for (const checkId of apiChecks) {
      if (typeof checkId !== "string" || existing.has(checkId)) continue;
      const lbl = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.name = "api-check";
      cb.setAttribute("name", "api-check");
      cb.value = checkId;
      lbl.append(cb, ` ${labels[checkId] || ACTIVE_SCENARIOS[checkId] || checkId}`);
      container.append(lbl);
    }
  }

  async function loadAssessmentCatalog() {
    try {
      const catalog = await fetchAssessmentCatalog();
      if (sseUnloading) return;
      if (catalog && typeof catalog === "object") {
        syncApiCheckCheckboxesFromCatalog(catalog);
      }
      if (pendingSavedDraft && reportRevision === 0 && !hasReportData()) {
        try {
          const hydrated = checkedReport(pendingSavedDraft.report);
          report = hydrated;
          assetId =
            report.assets.find(({ id }) => id === pendingSavedDraft.assetId)?.id ||
            report.assets[0]?.id ||
            "";
          hasUnexportedChanges = hasReportData();
          selectAsset(assetId);
          message("report");
          render();
        } catch {
          /* draft genuinely invalid even after catalog load */
        } finally {
          pendingSavedDraft = null;
        }
      }
    } catch {
      pendingSavedDraft = null;
      /* keep built-in catalog defaults */
    }
  }

  function getSelectedOpenApiEndpoint() {
    const idx = Number(el("openapi-endpoint")?.value);
    if (!Number.isInteger(idx) || idx < 0 || idx >= openapiEndpoints.length) return null;
    return openapiEndpoints[idx];
  }

  function joinBaseAndPath(baseUrl, relPath) {
    const parsed = new URL(baseUrl);
    const basePath = parsed.pathname.replace(/\/+$/, "");
    const rawRel = String(relPath || "/").trim() || "/";
    const qIdx = rawRel.indexOf("?");
    const pathPart = qIdx === -1 ? rawRel : rawRel.slice(0, qIdx);
    const queryPart = qIdx === -1 ? "" : rawRel.slice(qIdx);
    const cleanRel = pathPart.startsWith("/") ? pathPart : `/${pathPart}`;
    let joinedPath;
    if (!basePath || basePath === "/") {
      joinedPath = cleanRel;
    } else if (cleanRel === basePath || cleanRel.startsWith(`${basePath}/`)) {
      joinedPath = cleanRel;
    } else {
      joinedPath = `${basePath}${cleanRel}`;
    }
    return `${parsed.origin}${joinedPath}${queryPart}`;
  }

  function resolveEndpointUrl(ep) {
    if (!ep) return "";
    if (typeof ep.url === "string" && /^https?:\/\//i.test(ep.url.trim())) {
      return ep.url.trim();
    }
    const relPath =
      typeof ep.url === "string" && ep.url.trim().startsWith("/") ? ep.url.trim() : ep.path || "/";
    const baseCandidates = [
      el("openapi-base-url")?.value.trim(),
      ...openapiServers.filter((s) => typeof s === "string" && /^https?:\/\//i.test(s.trim())),
      report.assets.find((a) => a.id === assetId)?.name,
      el("api-url")?.value.trim(),
      el("active-url")?.value.trim(),
      el("openapi-url")?.value.trim(),
    ];
    for (const candidate of baseCandidates) {
      if (!candidate || !/^https?:\/\//i.test(candidate)) continue;
      try {
        return joinBaseAndPath(candidate, relPath);
      } catch {
        /* try next */
      }
    }
    return "";
  }

  function formatOpenApiSampleBody(sampleBody) {
    if (typeof sampleBody === "string") return sampleBody;
    if (sampleBody && typeof sampleBody === "object") {
      return JSON.stringify(sampleBody, null, 2);
    }
    return "";
  }

  function formatOpenApiSampleQuery(sampleQuery) {
    if (typeof sampleQuery === "string") {
      return sampleQuery.trim().replace(/^\?/, "");
    }
    if (sampleQuery && typeof sampleQuery === "object" && !Array.isArray(sampleQuery)) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(sampleQuery)) {
        if (typeof k === "string" && k && v !== undefined && v !== null) {
          params.append(k, String(v));
        }
      }
      return params.toString();
    }
    return "";
  }

  function updateOpenApiEndpointInfo() {
    const infoEl = el("openapi-endpoint-info");
    if (!infoEl) return;
    const ep = getSelectedOpenApiEndpoint();
    if (!ep) {
      infoEl.textContent = "";
      return;
    }
    const parts = [];
    if (ep.summary) parts.push(ep.summary);
    if (ep.requires_auth) parts.push("требует авторизацию");
    if (ep.deprecated) parts.push("deprecated");
    if (Array.isArray(ep.query_params) && ep.query_params.length) {
      parts.push(`query: ${ep.query_params.join(", ")}`);
    }
    if (Array.isArray(ep.request_fields) && ep.request_fields.length) {
      parts.push(`поля тела: ${ep.request_fields.slice(0, 6).join(", ")}`);
    }
    infoEl.textContent = parts.join(" · ");
  }

  function autofillFromOpenApi(targetForm) {
    const ep = getSelectedOpenApiEndpoint();
    if (!ep) {
      return message("openapi", "Сначала разберите спецификацию и выберите endpoint.", true);
    }
    const fullUrl = resolveEndpointUrl(ep);
    if (!fullUrl) {
      return message("openapi", "Укажите базовый URL (https://...) или выберите актив с URL.", true);
    }
    const method = String(ep.method || "GET").toUpperCase();
    const sampleBody = formatOpenApiSampleBody(ep.sample_body);
    const sampleQueryStr = formatOpenApiSampleQuery(ep.sample_query);
    const firstField = Array.isArray(ep.request_fields) && ep.request_fields[0] ? String(ep.request_fields[0]) : "";
    const firstQueryParam = Array.isArray(ep.query_params) && ep.query_params[0] ? String(ep.query_params[0]) : "";
    const isJson = !ep.request_content_type || String(ep.request_content_type).toLowerCase().includes("json");

    if (targetForm === "api") {
      const apiUrl =
        (method === "GET" || !sampleBody) && sampleQueryStr && !fullUrl.includes("?")
          ? `${fullUrl}?${sampleQueryStr}`
          : fullUrl;
      if (el("api-url")) el("api-url").value = apiUrl;
      if (el("api-method") && HTTP_METHODS.includes(method)) el("api-method").value = method;
      let firstFormKey = "";
      if (sampleBody) {
        const looksJson = isJson || typeof ep.sample_body === "object" || sampleBody.trim().startsWith("{");
        if (looksJson) {
          if (el("api-json-body")) el("api-json-body").value = sampleBody;
        } else {
          if (el("api-json-body")) el("api-json-body").value = "";
          try {
            const parsedUrl = new URL(apiUrl);
            const ctype = String(ep.request_content_type || "application/x-www-form-urlencoded");
            if (el("api-raw")) {
              el("api-raw").value = [
                `${method} ${parsedUrl.pathname}${parsedUrl.search} HTTP/1.1`,
                `Host: ${parsedUrl.host}`,
                `Content-Type: ${ctype}`,
                "",
                sampleBody,
              ].join("\n");
            }
          } catch {
            /* ignore raw assembly failure */
          }
          const formParams = new URLSearchParams(sampleBody);
          firstFormKey = formParams.keys().next().value || "";
        }
      }
      if (el("api-field") && (firstField || firstFormKey || firstQueryParam) && !el("api-field").value.trim()) {
        el("api-field").value = firstField || firstFormKey || firstQueryParam;
      }
      updateApiHints();
    } else if (targetForm === "active") {
      const activeUrl =
        sampleQueryStr && !fullUrl.includes("?") ? `${fullUrl}?${sampleQueryStr}` : fullUrl;
      if (el("active-url")) el("active-url").value = activeUrl;
      const activeMethodVal =
        method === "GET"
          ? "GET:query"
          : method === "DELETE"
            ? isJson && sampleBody
              ? "DELETE:json"
              : "DELETE:query"
            : `${HTTP_METHODS.includes(method) ? method : "POST"}:${isJson ? "json" : "form"}`;
      if (el("active-method")) {
        el("active-method").value = activeMethodVal;
        updateActiveMethodState();
      }
      if (el("active-body") && sampleBody) el("active-body").value = sampleBody;
      if (el("active-parameter") && (firstQueryParam || firstField)) {
        el("active-parameter").value = method === "GET" ? firstQueryParam || firstField : firstField || firstQueryParam;
      }
    } else if (targetForm === "access") {
      const accessUrl =
        method === "GET" && sampleQueryStr && !fullUrl.includes("?")
          ? `${fullUrl}?${sampleQueryStr}`
          : fullUrl;
      if (el("access-url")) el("access-url").value = accessUrl;
      if (el("access-method") && HTTP_METHODS.includes(method)) el("access-method").value = method;
      if (el("access-body") && sampleBody) el("access-body").value = sampleBody;
    }

    const templateHint = /\{[^}]+\}/.test(fullUrl)
      ? " Замените параметры пути в фигурных скобках ({id}) реальным значением."
      : "";
    const assetNote = assetId ? "" : " Добавьте или выберите актив для запуска.";
    message("openapi", `Endpoint ${method} ${ep.path || fullUrl} подставлен.${templateHint}${assetNote}`);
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

  try {
    const rawSaved = sessionStorage.getItem(STORAGE_KEY);
    const saved = rawSaved ? JSON.parse(rawSaved) : null;
    if (saved) {
      try {
        report = checkedReport(saved.report);
        assetId = report.assets.find(({ id }) => id === saved.assetId)?.id || report.assets[0]?.id || "";
        hasUnexportedChanges = hasReportData();
      } catch (err) {
        if (enableLiveSync && saved?.report?.version === 1) {
          pendingSavedDraft = saved;
        }
        throw err;
      }
    }
  } catch {
    message("report", "Не удалось открыть сохранённый черновик. Можно открыть ранее скачанный отчёт.", true);
  }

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
    if (sseUnloading) return;
    if (el("scope-viewer").open) {
      void loadScopeViewer({ quiet: true });
    }
  });
  el("scope-refresh")?.addEventListener("click", () => {
    if (sseUnloading) return;
    void loadScopeViewer();
  });

  openapiFile?.addEventListener("change", async () => {
    if (sseUnloading) return;
    const file = openapiFile.files[0];
    openapiFile.value = "";
    if (!file) return;
    try {
      const content = await readFileText(file, MAX_ARTIFACT_BYTES);
      if (sseUnloading) return;
      if (el("openapi-spec")) el("openapi-spec").value = content;
      if (el("openapi-url")) el("openapi-url").value = "";
      message("openapi", "Файл спецификации загружен. Нажмите «Разобрать OpenAPI».");
    } catch (error) {
      if (!sseUnloading) message("openapi", error.message, true);
    }
  });
  el("openapi-parse")?.addEventListener("click", async () => {
    if (sseUnloading || openapiParseInFlight) return;
    const specText = el("openapi-spec")?.value || "";
    const specUrl = el("openapi-url")?.value.trim() || "";
    const baseUrl = el("openapi-base-url")?.value.trim() || "";
    if (!specText.trim() && !specUrl) {
      return message("openapi", "Вставьте OpenAPI/Swagger спецификацию, загрузите файл или укажите URL спецификации.", true);
    }
    if (specText.trim() && specUrl) {
      return message("openapi", "Укажите либо текст спецификации, либо URL спецификации (не оба поля сразу).", true);
    }
    const parseBtn = el("openapi-parse");
    openapiParseInFlight = true;
    if (parseBtn) parseBtn.disabled = true;
    message("openapi", "Разбор OpenAPI-спецификации…");
    try {
      const reqPayload = specText.trim()
        ? { spec_text: specText, base_url: baseUrl }
        : { spec_url: specUrl, base_url: baseUrl };
      const res = await parseOpenApiSpecRequest(reqPayload);
      if (sseUnloading) return;
      openapiEndpoints = Array.isArray(res.endpoints) ? res.endpoints : [];
      openapiServers = Array.isArray(res.servers)
        ? res.servers
        : Array.isArray(res.spec_summary?.server_urls)
          ? res.spec_summary.server_urls
          : [];
      const selectEl = el("openapi-endpoint");
      if (selectEl) {
        selectEl.replaceChildren(
          ...openapiEndpoints.map((ep, idx) =>
            new Option(
              `${String(ep.method || "GET").toUpperCase()} ${ep.path || "/"}${ep.summary ? ` — ${ep.summary}` : ""}`,
              String(idx)
            )
          )
        );
        selectEl.value = openapiEndpoints.length ? "0" : "";
      }
      if (el("openapi-results")) el("openapi-results").hidden = openapiEndpoints.length === 0;
      updateOpenApiEndpointInfo();
      const warnings = Array.isArray(res.warnings) && res.warnings.length ? ` Предупреждения: ${res.warnings.slice(0, 2).join("; ")}` : "";
      message("openapi", `Найдено endpoints: ${openapiEndpoints.length}.${warnings}`);
    } catch (error) {
      message("openapi", error.message, true);
      if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
    } finally {
      openapiParseInFlight = false;
      if (parseBtn) parseBtn.disabled = false;
    }
  });
  el("openapi-endpoint")?.addEventListener("change", updateOpenApiEndpointInfo);
  el("openapi-fill-api")?.addEventListener("click", () => autofillFromOpenApi("api"));
  el("openapi-fill-active")?.addEventListener("click", () => autofillFromOpenApi("active"));
  el("openapi-fill-access")?.addEventListener("click", () => autofillFromOpenApi("access"));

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
    if (report.assets.some((asset) => asset.name === name)) return message("scope", "Актив с таким названием уже есть.", true);
    if (report.assets.length >= MAX_ASSETS) return message("scope", `Отчёт вмещает до ${MAX_ASSETS} активов.`, true);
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
    save({ markUnexported: hasUnexportedChanges });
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
    severityFilter = severityFilterEl.value || "all";
    render();
  });
  owaspFilterEl?.addEventListener("change", () => {
    owaspFilter = owaspFilterEl.value || "all";
    render();
  });
  sourceFilterEl?.addEventListener("change", () => {
    sourceFilter = sourceFilterEl.value || "all";
    render();
  });
  statusFilterEl?.addEventListener("change", () => {
    statusFilter = statusFilterEl.value || "all";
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

  function recordActive(payload, result, targetAssetId, targetReport, retestId = "") {
    if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) return;
    const findingsList = Array.isArray(result?.findings) ? result.findings : [];
    const reqCount = Number.isInteger(result?.requests) ? result.requests : 0;
    const added = addFindings(findingsList, targetAssetId, "active", payload);
    let targetLabel = String(payload?.url || "").trim() || "target";
    try {
      const target = new URL(payload.url);
      targetLabel = `${target.origin}${target.pathname}`;
    } catch {
      /* keep raw fallback */
    }
    const names =
      payload.mode === "access"
        ? [payload.access_kind === "function" ? "Сравнение функции (BFLA)" : "Сравнение объекта (BOLA)"]
        : (payload.mode === "api" ? payload.checks : payload.scenarios).map((item) => ACTIVE_SCENARIOS[item] || item);
    const summary = `${targetLabel.slice(0, 170)}; ${names.join(", ").slice(0, 100)}; запросов: ${reqCount}`.slice(
      0,
      300
    );
    const outcomes = sanitizeCheckOutcomes(result?.results);
    const method = sanitizeCheckMethod(result?.method || payload.request_method);
    const comparison = sanitizeComparison(result?.comparison);
    const specSummary = sanitizeSpecSummary(result?.spec_summary);
    let checksFull = false;
    if (report.checks.length < MAX_CHECKS) {
      report.checks.push({
        assetId: targetAssetId,
        kind: "active",
        at: new Date().toISOString(),
        count: Math.min(findingsList.length, MAX_FINDINGS),
        summary,
        outcomes,
        ...(method ? { method } : {}),
        ...(comparison ? { comparison } : {}),
        ...(specSummary ? { spec_summary: specSummary } : {}),
      });
    } else {
      checksFull = true;
    }
    if (retestId) {
      const finding = report.findings.find((item) => item.id === retestId && item.assetId === targetAssetId);
      if (finding) {
        if (findingsList.some((item) => item?.rule === finding.rule)) {
          finding.status = "reopened";
          finding.updatedAt = new Date().toISOString();
        } else if (
          outcomes.length > 0 &&
          outcomes.every((item) => item.status !== "error" && item.status !== "inconclusive")
        ) {
          finding.status = "verified";
          finding.updatedAt = new Date().toISOString();
        }
      }
    }
    if (targetAssetId === assetId) {
      const targetPanel = payload.mode === "access" ? "access" : payload.mode === "api" ? "api" : "active";
      const output = el(`${targetPanel}-results`);
      const resultItems = outcomes.map(buildOutcomeRowElement);
      if (payload.mode === "access" && comparison?.length) {
        resultItems.push(buildComparisonRowElement(comparison));
      }
      if (payload.mode === "api" && specSummary) {
        resultItems.push(buildSpecSummaryElement(specSummary));
      }
      output.replaceChildren(...resultItems);
      const limitNote = checksFull ? ` История проверок заполнена (${MAX_CHECKS}).` : "";
      message(
        targetPanel,
        `Запросов: ${reqCount}. Срабатываний: ${findingsList.length}. Новых находок: ${added}.${limitNote}`,
        checksFull
      );
    }
    save();
    render();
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

  function cancelSingleAssessment() {
    if (!activeSingleRun || activeSingleRun.cancelRequested) return;
    activeSingleRun.cancelRequested = true;
    if (activeSingleRun.cancelBtn) activeSingleRun.cancelBtn.disabled = true;
    activeSingleRun.controller.abort();
    message(activeSingleRun.panelName, "Остановка проверки…");
    activeSingleRun.cancelPromise = cancelAssessment().catch((err) => {
      if (err?.status === 401 || err?.status === 403) handleAuthError(err.message);
    });
  }

  for (const cancelId of ["active-cancel", "access-cancel", "api-cancel"]) {
    el(cancelId)?.addEventListener("click", cancelSingleAssessment);
  }

  async function runSingleAssessment({
    panelName,
    formEl,
    cancelBtn,
    busyMessage,
    credentialScope,
    buildPayload,
    validatePayload = null,
    retestId = "",
  }) {
    const targetAssetId = assetId;
    const targetReport = report;
    let payload;
    try {
      payload = buildPayload();
    } catch (error) {
      return message(panelName, error.message, true);
    }
    if (validatePayload && !validatePayload(payload)) return;
    if (report.checks.length >= MAX_CHECKS) {
      return message(panelName, `Отчёт вмещает до ${MAX_CHECKS} проверок.`, true);
    }
    const button = formEl.querySelector('button[type="submit"]');
    const runState = {
      panelName,
      cancelBtn,
      controller: new AbortController(),
      cancelRequested: false,
      cancelPromise: null,
    };
    activeSingleRun = runState;
    setBusyState(true, button);
    if (cancelBtn) cancelBtn.disabled = false;
    message(panelName, busyMessage);
    try {
      const result = await sendAssessment(payload, { signal: runState.controller.signal });
      if (runState.cancelRequested || result?.cancelled === true || result?.status === "cancelled") {
        if (targetReport === report) message(panelName, "Проверка отменена пользователем.", false);
        return;
      }
      recordActive(payload, result, targetAssetId, targetReport, retestId);
      if (shouldClearSecretsAfterSuccess()) clearFormCredentials(credentialScope);
    } catch (error) {
      if (runState.cancelRequested || error?.name === "AbortError") {
        if (targetReport === report) message(panelName, "Проверка отменена пользователем.", false);
      } else {
        if (targetReport === report) message(panelName, error.message, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
    } finally {
      if (runState.cancelPromise) {
        await runState.cancelPromise.catch(() => {});
      }
      if (activeSingleRun === runState) activeSingleRun = null;
      if (cancelBtn) cancelBtn.disabled = true;
      setBusyState(false, button);
    }
  }

  el("active-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (sseUnloading) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    await runSingleAssessment({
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

  function createAbortError(messageText = "Серия отменена пользователем.") {
    const err = new Error(messageText);
    err.name = "AbortError";
    return err;
  }

  function waitQueueStep(ms, queue) {
    if (queue.cancelled || queue.controller.signal.aborted) {
      return Promise.reject(createAbortError());
    }
    if (!ms || ms <= 0) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const signal = queue.controller.signal;
      const onAbort = () => {
        clearTimeout(timerId);
        reject(createAbortError());
      };
      const timerId = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async function waitWhilePausedOrDelay(delayMs, queue) {
    const waitPaused = async () => {
      while (queue.paused) {
        if (queue.cancelled || queue.controller.signal.aborted) {
          throw createAbortError();
        }
        await new Promise((resolve, reject) => {
          const signal = queue.controller.signal;
          const cleanup = () => {
            signal.removeEventListener("abort", onAbort);
            queue.resumeWaiter = null;
          };
          const onAbort = () => {
            cleanup();
            reject(createAbortError());
          };
          queue.resumeWaiter = () => {
            cleanup();
            resolve();
          };
          signal.addEventListener("abort", onAbort, { once: true });
        });
      }
    };

    await waitPaused();
    if (delayMs > 0) {
      await waitQueueStep(delayMs, queue);
      await waitPaused();
    }
  }

  el("active-start-queue").addEventListener("click", async () => {
    if (sseUnloading || !assetId || assessmentBusy) return;
    const urls = el("active-queue").value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!urls.length || urls.length > 10 || new Set(urls).size !== urls.length) {
      return message("active", "Укажите от 1 до 10 разных URL.", true);
    }
    if (el("active-raw").value) {
      return message("active", "Скопированный запрос запускается отдельно для одного URL.", true);
    }
    if (report.checks.length + urls.length > MAX_CHECKS) {
      return message("active", "Не хватит места в истории проверок.", true);
    }
    let payloads;
    try {
      payloads = urls.map(activePayload);
    } catch (error) {
      return message("active", error.message, true);
    }
    if (payloads.some((payload) => !payload.scenarios.length)) {
      return message("active", "Выберите сценарии.", true);
    }
    const targetAssetId = assetId;
    const targetReport = report;
    const queue = {
      paused: false,
      cancelled: false,
      controller: new AbortController(),
      resumeWaiter: null,
      cancelPromise: null,
    };
    activeQueue = queue;
    setBusyState(true, el("active-start-queue"));
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
    if (el("active-cancel-queue")) el("active-cancel-queue").disabled = false;
    let completed = 0;
    try {
      for (const payload of payloads) {
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        await waitWhilePausedOrDelay(completed > 0 ? payload.delay_ms : 0, queue);
        if (targetReport !== report || !report.assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        message("active", `Серия: ${completed + 1} из ${payloads.length}…`);
        const result = await sendAssessment(payload, { signal: queue.controller.signal });
        if (queue.cancelled || result?.cancelled === true || result?.status === "cancelled") {
          throw createAbortError();
        }
        recordActive(payload, result, targetAssetId, targetReport);
        completed += 1;
      }
      message("active", `Серия завершена: ${completed} из ${payloads.length}.`);
      if (shouldClearSecretsAfterSuccess()) clearFormCredentials("active");
    } catch (error) {
      if (queue.cancelled || error?.name === "AbortError") {
        message("active", `Серия отменена после ${completed} проверок.`, false);
      } else {
        message("active", `Серия остановлена после ${completed} проверок: ${error.message}`, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
    } finally {
      if (queue.cancelPromise) {
        await queue.cancelPromise.catch(() => {});
      }
      activeQueue = null;
      setBusyState(false, el("active-start-queue"));
      el("active-pause-queue").disabled = true;
      el("active-resume-queue").disabled = true;
      if (el("active-cancel-queue")) el("active-cancel-queue").disabled = true;
    }
  });
  el("active-pause-queue").addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    activeQueue.paused = true;
    el("active-pause-queue").disabled = true;
    el("active-resume-queue").disabled = false;
    message("active", "Серия на паузе перед следующим URL.");
  });
  el("active-resume-queue").addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    activeQueue.paused = false;
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
    activeQueue.resumeWaiter?.();
  });
  el("active-cancel-queue")?.addEventListener("click", () => {
    if (!activeQueue) return;
    activeQueue.cancelled = true;
    activeQueue.paused = false;
    activeQueue.resumeWaiter = null;
    activeQueue.controller.abort();
    activeQueue.cancelPromise = cancelAssessment().catch((err) => {
      if (err?.status === 401 || err?.status === 403) handleAuthError(err.message);
    });
    el("active-pause-queue").disabled = true;
    el("active-resume-queue").disabled = true;
    el("active-cancel-queue").disabled = true;
    message("active", "Остановка серии…");
  });

  el("access-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (sseUnloading) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    await runSingleAssessment({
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
    if (sseUnloading) return;
    const retestId = retestFindingId;
    retestFindingId = "";
    if (!assetId || assessmentBusy) return;
    await runSingleAssessment({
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
  artifact.addEventListener("input", () => { artifactRevision += 1; });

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
      const added = addFindings(items, assetId, kind);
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
      const added = addFindings([{
        rule: "MANUAL", title, evidence, severity: el("finding-severity").value,
        recommendation: el("finding-recommendation").value.trim(),
      }], assetId, "manual");
      if (added) event.currentTarget.reset();
      message("manual", added ? "Находка сохранена." : "Такая находка уже есть.");
      save();
      render();
    } catch (error) {
      message("manual", error.message, true);
    }
  });

  el("import").addEventListener("click", () => sarifFile.click());
  sarifFile.addEventListener("change", async () => {
    const file = sarifFile.files[0];
    sarifFile.value = "";
    if (!file || !assetId) return;
    const targetAssetId = assetId;
    const targetReport = report;
    try {
      const data = await readJsonFile(file);
      if (targetReport !== report) return;
      const targetAsset = report.assets.find(({ id }) => id === targetAssetId);
      if (!targetAsset) {
        message("import", "Выбранный актив был удалён во время импорта.", true);
        return;
      }
      const findings = sarifFindings(data);
      const added = addFindings(findings, targetAssetId, "sarif");
      message("import", `${targetAsset.name} · Импортировано находок: ${added}.`);
      save();
      render();
    } catch (error) {
      if (targetReport === report) message("import", error.message, true);
    }
  });

  el("open-report").addEventListener("click", () => reportFile.click());
  reportFile.addEventListener("change", async () => {
    const file = reportFile.files[0];
    reportFile.value = "";
    if (!file) return;
    const revision = reportRevision;
    try {
      const imported = checkedReport(await readJsonFile(file));
      if (revision !== reportRevision) throw new Error("Черновик изменился во время загрузки. Откройте файл ещё раз.");
      if (report.assets.length && !window.confirm("Заменить текущий черновик? Чтобы сохранить его, сначала скачайте отчёт.")) return;
      report = imported;
      selectAsset(report.assets[0]?.id || "");
      message("scope");
      if (save({ markUnexported: false })) message("report", "Отчёт открыт.");
      render();
    } catch (error) {
      message("report", error.message, true);
    }
  });

  function download(content, mime, extension) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `qwen-assessment-${new Date().toISOString().slice(0, 10)}.${extension}`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  el("export").addEventListener("click", () => {
    download(JSON.stringify(report, null, 2), "application/json", "json");
    hasUnexportedChanges = false;
  });
  el("export-sarif").addEventListener("click", () => download(JSON.stringify(toSarif(report), null, 2), "application/sarif+json", "sarif"));
  el("export-html").addEventListener("click", () => download(toHtml(report), "text/html", "html"));

  el("reset-draft").addEventListener("click", () => {
    if (!hasReportData()) return;
    if (
      typeof window.confirm === "function" &&
      !window.confirm("Сбросить весь черновик аудита (активы, находки и историю проверок)?")
    ) {
      return;
    }
    report = { version: 1, assets: [], findings: [], checks: [] };
    selectAsset("");
    clearAllSecrets({ clearProfiles: true });
    hasUnexportedChanges = false;
    try {
      sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
    message("scope");
    message("report", "Черновик сброшен.");
    render();
  });

  const seenChatRunIds = new Set();
  const seenStartedRunIds = new Set();
  let sseHandle = null;
  let sseRetryTimer = null;
  let sseWatchdogTimer = null;
  let sseHeartbeatTimer = null;
  let sseConnected = false;
  let sseTransientRetries = 0;
  let sseUnloading = false;
  let authBannerVisible = false;
  let attemptedTabRecovery = false;
  let unsubscribeTabSync = null;

  function showAuthBanner(detail = "") {
    authBannerVisible = true;
    const banner = el("auth-banner");
    if (banner) banner.hidden = false;
    const detailEl = el("auth-detail");
    if (detailEl && detail) detailEl.textContent = detail;
  }

  function hideAuthBanner() {
    authBannerVisible = false;
    const banner = el("auth-banner");
    if (banner) banner.hidden = true;
  }

  function clearSseWatchdogs() {
    if (sseWatchdogTimer !== null) {
      clearTimeout(sseWatchdogTimer);
      sseWatchdogTimer = null;
    }
    if (sseHeartbeatTimer !== null) {
      clearTimeout(sseHeartbeatTimer);
      sseHeartbeatTimer = null;
    }
  }

  function resetHeartbeatWatchdog(handle, useFetchAuth) {
    if (sseHeartbeatTimer !== null) {
      clearTimeout(sseHeartbeatTimer);
      sseHeartbeatTimer = null;
    }
    if (sseHandle !== handle || sseUnloading) return;
    sseHeartbeatTimer = setTimeout(() => {
      sseHeartbeatTimer = null;
      if (sseHandle !== handle || sseUnloading) return;
      closeAssessmentSse();
      scheduleSseReconnect({ forceHeaderAuth: useFetchAuth || isCookielessMode() });
    }, SSE_HEARTBEAT_TIMEOUT_MS);
  }

  function markAssessmentSseActivity(handle, useFetchAuth) {
    if (sseHandle !== handle || sseUnloading) return;
    sseConnected = true;
    sseTransientRetries = 0;
    attemptedTabRecovery = false;
    if (sseWatchdogTimer !== null) {
      clearTimeout(sseWatchdogTimer);
      sseWatchdogTimer = null;
    }
    hideAuthBanner();
    resetHeartbeatWatchdog(handle, useFetchAuth);
  }

  function closeAssessmentSse() {
    sseConnected = false;
    clearSseWatchdogs();
    if (sseRetryTimer !== null) {
      clearTimeout(sseRetryTimer);
      sseRetryTimer = null;
    }
    if (sseHandle) {
      try {
        sseHandle.close();
      } catch (_) {
        /* ignore */
      }
      sseHandle = null;
    }
  }

  function handleAuthError(detail = "") {
    clearAuthTokens();
    closeAssessmentSse();
    showAuthBanner(
      detail ||
        "Сессионный токен недействителен или cookie заблокированы. Откройте ссылку из терминала или введите токен:"
    );
  }

  async function tryRecoverTabToken() {
    if (attemptedTabRecovery) return "";
    attemptedTabRecovery = true;
    const tok = await requestAuthTokenFromTabs({ timeoutMs: 200 });
    if (tok) {
      setMemoryAuthToken(tok, { persist: false });
      return tok;
    }
    return "";
  }

  function recordChatAssessment(payload) {
    if (payload.status === "cancelled" || payload.cancelled === true) {
      const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
      if (runId) {
        if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
        seenChatRunIds.add(runId);
      }
      message("sync", "Проверка из чата отменена.", false);
      return;
    }
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    if (runId && seenChatRunIds.has(runId)) return;
    if (runId) {
      if (seenChatRunIds.size >= 500) seenChatRunIds.clear();
      seenChatRunIds.add(runId);
    }
    const normalized = normalizeChatAssessmentEvent(payload);
    if (!normalized) return;

    if (normalized.outcomes.length === 0 && normalized.findings.length === 0) {
      const errNote = payload.error ? `: ${payload.error}` : "";
      message(
        "sync",
        `Проверка из чата завершена (${payload.status || "error"})${errNote}.`,
        payload.status === "error"
      );
      return;
    }

    let targetAsset = normalized.url
      ? findMatchingAsset(report.assets, normalized.url, assetId)
      : report.assets.find((item) => item.id === assetId) || null;
    let createdAsset = false;
    if (!targetAsset) {
      if (report.assets.length >= MAX_ASSETS) {
        message("sync", `Результаты чата не записаны: достигнут лимит активов (${MAX_ASSETS}).`, true);
        return;
      }
      targetAsset = {
        id: crypto.randomUUID(),
        name: (normalized.origin || "chat-target").slice(0, 160),
        scope: "Добавлен автоматически из чата",
      };
      report.assets.push(targetAsset);
      createdAsset = true;
    }

    let added = 0;
    try {
      added = addFindings(normalized.findings, targetAsset.id, "active");
    } catch (error) {
      message("sync", error.message, true);
      return;
    }

    if (report.checks.length >= MAX_CHECKS) {
      message("sync", `История проверок заполнена (${MAX_CHECKS}).`, true);
      save();
      render();
      return;
    }

    report.checks.push({
      assetId: targetAsset.id,
      kind: "active",
      at: normalized.at,
      count: normalized.findings.length,
      summary: normalized.summary,
      outcomes: normalized.outcomes,
      ...(normalized.method ? { method: normalized.method } : {}),
      ...(normalized.comparison ? { comparison: normalized.comparison } : {}),
      ...(normalized.spec_summary ? { spec_summary: normalized.spec_summary } : {}),
    });
    if (!assetId || (createdAsset && !report.assets.some((item) => item.id === assetId))) {
      selectAsset(targetAsset.id);
    }
    save();
    render();
    message(
      "sync",
      `Синхронизация из чата (${targetAsset.name}): запросов ${normalized.requests}, срабатываний ${normalized.findings.length}, новых находок ${added}.`
    );
  }

  function handleSyncEvent(eventName, payload) {
    if (!payload || typeof payload !== "object") return;
    if (eventName === "scope" && el("scope-viewer")?.open) {
      const scopeDoc = payload.scope && typeof payload.scope === "object" ? payload.scope : payload;
      if (typeof scopeDoc.content === "string") {
        renderScopeViewer(scopeDoc);
      }
      return;
    }
    if (payload.source !== "chat" && payload.source !== "ui") return;
    const runId = typeof payload.run_id === "string" ? payload.run_id.trim() : "";
    const safeUrl = typeof payload.url === "string" ? sanitizeNonSecretUrl(payload.url) : "";
    const modeLabel = payload.mode ? ` (${payload.mode})` : "";
    const urlLabel = safeUrl ? `: ${safeUrl}` : "";

    if (eventName === "assessment_started") {
      if (runId) {
        if (seenStartedRunIds.has(runId)) return;
        if (seenStartedRunIds.size >= 500) seenStartedRunIds.clear();
        seenStartedRunIds.add(runId);
      }
      if (payload.source === "chat") {
        message("sync", `Чат запустил проверку${modeLabel}${urlLabel}…`);
      } else if (!assessmentBusy && !activeSingleRun && !activeQueue) {
        message("sync", `Другая вкладка запустила проверку${modeLabel}${urlLabel}…`);
      }
      return;
    }
    if (eventName === "assessment_finished") {
      if (payload.source === "chat") {
        recordChatAssessment(payload);
      } else if (!assessmentBusy && !activeSingleRun && !activeQueue) {
        const cancelled = payload.status === "cancelled" || payload.cancelled === true;
        message(
          "sync",
          cancelled
            ? "Проверка в другой вкладке отменена."
            : `Проверка в другой вкладке завершена${modeLabel}${urlLabel}.`
        );
      }
    }
  }

  function scheduleSseReconnect({ forceHeaderAuth = false } = {}) {
    if (sseUnloading || authBannerVisible || sseRetryTimer !== null) return;
    const delay =
      sseTransientRetries < SSE_TRANSIENT_BACKOFF_MS.length
        ? SSE_TRANSIENT_BACKOFF_MS[sseTransientRetries++]
        : 4000;
    sseRetryTimer = setTimeout(() => {
      sseRetryTimer = null;
      if (!sseUnloading && !authBannerVisible) {
        connectAssessmentSse({ forceHeaderAuth: forceHeaderAuth || isCookielessMode() });
      }
    }, delay);
  }

  function connectAssessmentSse({ forceHeaderAuth = false } = {}) {
    if (sseUnloading) return;
    closeAssessmentSse();
    const token = getAuthToken();
    const useFetchStream = Boolean(token && (forceHeaderAuth || isCookielessMode()));

    if (useFetchStream) {
      const abortCtrl = new AbortController();
      const handle = {
        close() {
          abortCtrl.abort();
        },
      };
      sseHandle = handle;
      sseWatchdogTimer = setTimeout(() => {
        sseWatchdogTimer = null;
        if (sseHandle !== handle || sseConnected || sseUnloading) return;
        closeAssessmentSse();
        scheduleSseReconnect({ forceHeaderAuth: true });
      }, SSE_CONNECT_TIMEOUT_MS);
      openFetchSseConnection({
        path: "/api/events",
        signal: abortCtrl.signal,
        shouldContinue: () => sseHandle === handle && !sseUnloading && !abortCtrl.signal.aborted,
        onOpen: () => markAssessmentSseActivity(handle, true),
        onComment: () => markAssessmentSseActivity(handle, true),
        onEvent: (eventName, rawData) => {
          if (sseHandle !== handle) return;
          markAssessmentSseActivity(handle, true);
          if (eventName === "snapshot" || eventName === "state") {
            try {
              captureCsrfToken(JSON.parse(rawData));
            } catch (_) {
              /* ignore */
            }
            return;
          }
          if (eventName === "resync") {
            void loadAssessmentCatalog();
            if (el("scope-viewer")?.open) void loadScopeViewer({ quiet: true });
            return;
          }
          if (eventName === "assessment_started" || eventName === "assessment_finished" || eventName === "scope") {
            try {
              handleSyncEvent(eventName, JSON.parse(rawData));
            } catch (_) {
              /* ignore */
            }
          }
        },
        onUnauthorized: async () => {
          if (sseHandle !== handle || sseUnloading) return;
          const recovered = await tryRecoverTabToken();
          if (sseHandle !== handle || sseUnloading) return;
          if (recovered) {
            connectAssessmentSse({ forceHeaderAuth: true });
          } else {
            handleAuthError();
          }
        },
        onFallback: () => {
          if (sseHandle === handle) {
            closeAssessmentSse();
            scheduleSseReconnect({ forceHeaderAuth: true });
          }
        },
        onDisconnect: () => {
          if (sseHandle === handle) {
            closeAssessmentSse();
            scheduleSseReconnect({ forceHeaderAuth: true });
          }
        },
      });
      return;
    }

    if (typeof EventSource !== "function") return;
    const source = new EventSource("/api/events");
    const handle = {
      close() {
        source.onerror = null;
        source.close();
      },
    };
    sseHandle = handle;
    sseWatchdogTimer = setTimeout(() => {
      sseWatchdogTimer = null;
      if (sseHandle !== handle || sseConnected || sseUnloading) return;
      closeAssessmentSse();
      scheduleSseReconnect({ forceHeaderAuth: false });
    }, SSE_CONNECT_TIMEOUT_MS);
    source.addEventListener("open", () => markAssessmentSseActivity(handle, false));
    for (const evName of ["snapshot", "state"]) {
      source.addEventListener(evName, (ev) => {
        if (sseHandle !== handle) return;
        markAssessmentSseActivity(handle, false);
        try {
          captureCsrfToken(JSON.parse(ev.data));
        } catch (_) {
          /* ignore */
        }
      });
    }
    source.addEventListener("heartbeat", () => markAssessmentSseActivity(handle, false));
    source.addEventListener("resync", () => {
      if (sseHandle !== handle) return;
      markAssessmentSseActivity(handle, false);
      void loadAssessmentCatalog();
      if (el("scope-viewer")?.open) void loadScopeViewer({ quiet: true });
    });
    for (const evName of ["assessment_started", "assessment_finished", "scope"]) {
      source.addEventListener(evName, (ev) => {
        if (sseHandle !== handle) return;
        markAssessmentSseActivity(handle, false);
        try {
          handleSyncEvent(evName, JSON.parse(ev.data));
        } catch (_) {
          /* ignore */
        }
      });
    }
    source.onerror = async () => {
      if (sseHandle !== handle || sseUnloading) return;
      closeAssessmentSse();
      const check = await verifyCookieRejection();
      if (sseUnloading) return;
      if (check.rejected) {
        setCookielessMode(true);
        const existing = getAuthToken();
        const recovered = existing || (await tryRecoverTabToken());
        if (sseUnloading) return;
        if (recovered) {
          if (existing) setMemoryAuthToken(existing, { persist: true });
          connectAssessmentSse({ forceHeaderAuth: true });
        } else {
          handleAuthError();
        }
        return;
      }
      scheduleSseReconnect({ forceHeaderAuth: false });
    };
  }

  el("reauth-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = el("reauth-token-input");
    const raw = String(input?.value || "").trim();
    if (!raw) {
      showAuthBanner("Введите токен авторизации из терминала.");
      input?.focus?.();
      return;
    }
    const submitBtn = el("reauth-submit");
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await fetch("/api/state", {
        method: "GET",
        credentials: "same-origin",
        headers: buildApiHeaders({ "X-Qwen-Token": raw }, { includeAuth: false, includeCsrf: false }),
      });
      const { data } = await readJsonResponse(res);
      if (!res.ok) {
        if (res.status === 401 || res.status === 403) {
          handleAuthError("Неверный токен авторизации (403). Проверьте токен из терминала.");
          return;
        }
        showAuthBanner(`Ошибка проверки токена: HTTP ${res.status}`);
        return;
      }
      setMemoryAuthToken(raw, { persist: isCookielessMode() });
      captureCsrfToken(data);
      if (input) input.value = "";
      attemptedTabRecovery = false;
      hideAuthBanner();
      connectAssessmentSse({ forceHeaderAuth: isCookielessMode() });
      void loadAssessmentCatalog();
      if (el("scope-viewer")?.open) {
        void loadScopeViewer({ quiet: true });
      }
    } catch (err) {
      showAuthBanner(`Не удалось связаться с сервером: ${err.message}`);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  const onPageHide = () => {
    sseUnloading = true;
    closeAssessmentSse();
  };
  const onPageShow = (ev) => {
    if (ev?.persisted || sseUnloading) {
      sseUnloading = false;
      attemptedTabRecovery = false;
      if (enableLiveSync && !authBannerVisible) {
        if (typeof unsubscribeTabSync !== "function") {
          unsubscribeTabSync = subscribeTabAssessmentEvents(handleSyncEvent);
        }
        connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
        void loadAssessmentCatalog();
        if (el("scope-viewer")?.open) {
          void loadScopeViewer({ quiet: true });
        }
      }
    }
  };
  const onVisibilityChange = () => {
    if (sseUnloading || authBannerVisible || typeof document === "undefined" || document.hidden) return;
    if (enableLiveSync && !sseHandle && !sseRetryTimer) {
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
    }
  };
  const cleanup = () => {
    onPageHide();
    if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
      window.removeEventListener("beforeunload", onBeforeUnload);
    }
    if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
      document.removeEventListener("visibilitychange", onVisibilityChange);
    }
    if (typeof unsubscribeTabSync === "function") {
      unsubscribeTabSync();
      unsubscribeTabSync = null;
    }
  };
  activeAssessmentTeardown = cleanup;
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", onVisibilityChange);
  }

  let syncReady = Promise.resolve();
  if (enableLiveSync) {
    unsubscribeTabSync = subscribeTabAssessmentEvents(handleSyncEvent);
    syncReady = (async () => {
      if (sseUnloading) return;
      if (isCookielessMode() && !getAuthToken()) {
        const tok = await tryRecoverTabToken();
        if (sseUnloading) return;
        if (!tok) {
          showAuthBanner(
            "Сессионный токен не найден в текущей вкладке. Введите токен из терминала или откройте рабочую область по ссылке запуска:"
          );
          return;
        }
      }
      connectAssessmentSse({ forceHeaderAuth: Boolean(getAuthToken() && isCookielessMode()) });
      void loadAssessmentCatalog();
    })();
  }

  return { teardown: cleanup, syncReady };
}

if (typeof document !== "undefined") {
  initAssessmentPage();
}
