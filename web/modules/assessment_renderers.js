import {
  ACTIVE_SCENARIOS,
  CHECKS,
  SEVERITIES,
  SEVERITY_BADGES,
  SOURCES,
  STATUSES,
  buildDiagnosticsDetailItems,
  formatComparisonRowCells,
  formatComparisonSummary,
  formatDiagnosticsSummary,
  formatSpecSummaryDetailItems,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
  getRetestScenario,
  parseScopeSections,
  sanitizeFindingTag,
} from "./assessment_helpers.js";

/**
 * Append OWASP API and CWE tag badges to a DOM container using safe textContent nodes.
 * @param {Element} container
 * @param {{owaspApi?: unknown, cwe?: unknown}} tags
 */
export function appendClassificationTags(container, { owaspApi = "", cwe = "" } = {}) {
  const cleanOwasp = sanitizeFindingTag(owaspApi, 48);
  const cleanCwe = sanitizeFindingTag(cwe, 48);
  if (cleanOwasp) {
    const owaspBadge = document.createElement("span");
    owaspBadge.className = "badge badge-cyan mono";
    owaspBadge.textContent = cleanOwasp;
    container.append(" ", owaspBadge);
  }
  if (cleanCwe) {
    const cweBadge = document.createElement("span");
    cweBadge.className = "badge badge-neutral mono";
    cweBadge.textContent = cleanCwe;
    container.append(" ", cweBadge);
  }
}

/**
 * Create a collapsible key-value definition list element for diagnostics or schema details.
 * @param {Array<{label: string, value: string, mono?: boolean}>} items
 * @param {object} [opts]
 * @returns {HTMLDetailsElement|null}
 */
export function createDefinitionGridElement(
  items,
  { detailsClass = "assessment-diag-details", summaryText = "Детали" } = {}
) {
  if (!Array.isArray(items) || items.length === 0) return null;
  const details = document.createElement("details");
  details.className = detailsClass;
  const summaryEl = document.createElement("summary");
  summaryEl.textContent = summaryText;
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

/**
 * Render structured per-check diagnostics into a safe collapsible `<details>` element.
 * @param {unknown} diag
 * @param {object} [opts]
 * @returns {HTMLDetailsElement|null}
 */
export function createDiagnosticsDetailsElement(diag, { detailsClass = "assessment-diag-details" } = {}) {
  const items = buildDiagnosticsDetailItems(diag);
  if (!items.length) return null;
  const summaryText = formatDiagnosticsSummary(diag);
  return createDefinitionGridElement(items, {
    detailsClass,
    summaryText: summaryText ? `Диагностика: ${summaryText}` : "Диагностика",
  });
}

/**
 * Render normalized role/status response comparison entries into a safe collapsible table.
 * @param {unknown} comparison
 * @param {object} [opts]
 * @returns {HTMLDetailsElement|null}
 */
export function createComparisonDetailsElement(
  comparison,
  {
    detailsClass = "assessment-diag-details",
    wrapClass = "assessment-cmp-wrap",
    tableClass = "assessment-cmp-table",
  } = {}
) {
  if (!Array.isArray(comparison) || comparison.length === 0) return null;
  const details = document.createElement("details");
  details.className = detailsClass;
  const sumEl = document.createElement("summary");
  sumEl.textContent = `Таблица сравнения ответов (${comparison.length})`;
  const wrap = document.createElement("div");
  if (wrapClass) wrap.className = wrapClass;
  const table = document.createElement("table");
  if (tableClass) table.className = tableClass;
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
    const cells = formatComparisonRowCells(entry, idx);
    const tr = document.createElement("tr");
    const roleTd = document.createElement("td");
    roleTd.textContent = cells.role;
    const methodTd = document.createElement("td");
    methodTd.className = "mono";
    methodTd.textContent = cells.method;
    const urlTd = document.createElement("td");
    urlTd.className = "mono";
    urlTd.textContent = cells.url;
    const statusTd = document.createElement("td");
    statusTd.className = "mono";
    statusTd.textContent = cells.statusText;
    const bytesTd = document.createElement("td");
    bytesTd.className = "mono";
    bytesTd.textContent = cells.bytesText;
    const shaTd = document.createElement("td");
    shaTd.className = "mono";
    shaTd.textContent = cells.shaShort;
    if (cells.shaFull) shaTd.title = cells.shaFull;
    tr.append(roleTd, methodTd, urlTd, statusTd, bytesTd, shaTd);
    tbody.append(tr);
  });
  table.append(thead, tbody);
  wrap.append(table);
  details.append(sumEl, wrap);
  return details;
}

/**
 * Render sanitized OpenAPI specification details into a safe collapsible `<details>` block.
 * @param {unknown} specSummary
 * @param {object} [opts]
 * @returns {HTMLDetailsElement|null}
 */
export function createSpecDetailsElement(specSummary, { detailsClass = "assessment-diag-details" } = {}) {
  const extraRows = formatSpecSummaryDetailItems(specSummary);
  if (!extraRows.length) return null;
  return createDefinitionGridElement(extraRows, {
    detailsClass,
    summaryText: "Детали OpenAPI",
  });
}

/**
 * Format an ISO timestamp safely with fallback when `at` is missing or unparseable.
 * @param {Intl.DateTimeFormat} dateFormat
 * @param {unknown} value
 * @returns {string}
 */
export function formatAssessmentTimestamp(dateFormat, value) {
  if (typeof value !== "string" && typeof value !== "number") return "—";
  const dt = new Date(value);
  if (Number.isNaN(dt.getTime())) {
    const raw = String(value ?? "").trim();
    return raw || "—";
  }
  return dateFormat.format(dt);
}

/**
 * Render one sanitized active/API check outcome item for panel results and check history.
 * @param {object} result
 * @returns {HTMLLIElement}
 */
export function buildOutcomeRowElement(result) {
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
  appendClassificationTags(head, {
    owaspApi: result.diagnostics?.owasp_api,
    cwe: result.diagnostics?.cwe,
  });
  item.append(head);

  const diagEl = createDiagnosticsDetailsElement(result.diagnostics);
  if (diagEl) item.append(diagEl);
  return item;
}

/**
 * Render a comparison summary line and expandable comparison table for check history/panel results.
 * @param {Array} comparison
 * @returns {HTMLLIElement}
 */
export function buildComparisonRowElement(comparison) {
  const cmpRow = document.createElement("li");
  cmpRow.className = "assessment-outcome-item";
  const summaryEl = document.createElement("div");
  summaryEl.className = "assessment-outcome-detail";
  summaryEl.textContent = `Сводка сравнения: ${formatComparisonSummary(comparison, {
    includeMethod: false,
    roleFallbackPrefix: "Запись",
    roleSeparator: " ",
  })}`;
  cmpRow.append(summaryEl);

  const details = createComparisonDetailsElement(comparison);
  if (details) cmpRow.append(details);
  return cmpRow;
}

/**
 * Render a sanitized OpenAPI specification summary row for API check results/history.
 * @param {object} specSummary
 * @returns {HTMLLIElement}
 */
export function buildSpecSummaryElement(specSummary) {
  const specRow = document.createElement("li");
  specRow.className = "assessment-outcome-item";
  const summaryEl = document.createElement("div");
  summaryEl.className = "assessment-outcome-detail";
  summaryEl.textContent = formatSpecSummaryText(specSummary);
  specRow.append(summaryEl);

  const details = createSpecDetailsElement(specSummary);
  if (details) specRow.append(details);
  return specRow;
}

/**
 * Update rendered SCOPE.md targets, mutations, private IP exceptions, raw block, and dirty indicator.
 * @param {(name: string) => Element|null} el
 * @param {object} scopeDoc
 */
export function renderScopeViewerElements(el, scopeDoc) {
  const content = typeof scopeDoc?.content === "string" ? scopeDoc.content : "";
  const parsed = parseScopeSections(content);
  const fillList = (listEl, entries, emptyText = "Нет записей") => {
    if (!listEl) return;
    if (!entries.length) {
      const li = document.createElement("li");
      li.textContent = emptyText;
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
  fillList(
    el("scope-targets"),
    parsed.targets,
    "Не ограничено (разрешены публичные и локальные/частные HTTP(S)-адреса)"
  );
  fillList(el("scope-mutations"), parsed.mutations);
  if (el("scope-mutations-wrap")) {
    el("scope-mutations-wrap").hidden = parsed.mutations.length === 0;
  }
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

/**
 * Synchronize API check checkbox labels (updating existing static checkboxes and appending dynamic ones).
 * @param {(name: string) => Element|null} el
 * @param {object} catalog
 */
export function syncApiCheckCheckboxesFromCatalog(el, catalog) {
  const apiChecks = catalog?.api?.checks;
  const labels = {
    ...(catalog?.labels && typeof catalog.labels === "object" ? catalog.labels : {}),
    ...(catalog?.api?.labels && typeof catalog.api.labels === "object" ? catalog.api.labels : {}),
  };
  const container = el("api-checks-box") || el("api-form")?.querySelector("fieldset");
  if (!Array.isArray(apiChecks) || !container) return;

  const existingByValue = new Map();
  for (const input of container.querySelectorAll('input[name="api-check"]')) {
    existingByValue.set(input.value, input);
    const labelText = labels[input.value] || ACTIVE_SCENARIOS[input.value];
    const parentLabel = input.parentNode?.tagName?.toLowerCase() === "label" ? input.parentNode : null;
    if (parentLabel && typeof labelText === "string" && labelText) {
      for (const child of [...(parentLabel.childNodes || [])]) {
        if (child !== input) child.remove?.();
      }
      parentLabel.append(` ${labelText}`);
    }
  }

  for (const rawEntry of apiChecks) {
    const checkId = typeof rawEntry === "string" ? rawEntry : rawEntry?.id;
    const entryLabel = typeof rawEntry === "object" && typeof rawEntry?.label === "string" ? rawEntry.label : "";
    if (typeof checkId !== "string" || !checkId || existingByValue.has(checkId)) continue;
    const lbl = document.createElement("label");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.name = "api-check";
    cb.setAttribute("name", "api-check");
    cb.value = checkId;
    lbl.append(cb, ` ${entryLabel || labels[checkId] || ACTIVE_SCENARIOS[checkId] || checkId}`);
    container.append(lbl);
    existingByValue.set(checkId, cb);
  }
}

/**
 * Build one finding row element with WCAG controls, tag badges, and safe fallbacks.
 * @param {object} finding
 * @param {object} ctx
 * @returns {HTMLLIElement}
 */
export function buildFindingRowElement(
  finding,
  {
    index = 0,
    assessmentBusy = false,
    onStatusChange,
    onDeleteFinding,
    onRetestFinding,
  } = {}
) {
  const row = document.createElement("li");
  const title = document.createElement("h3");
  title.textContent = finding.title || finding.rule || "Находка";
  const tagStrip = document.createElement("div");
  tagStrip.className = "assessment-tag-strip";
  const sevBadge = document.createElement("span");
  sevBadge.className = SEVERITY_BADGES[finding.severity] || "badge badge-neutral";
  sevBadge.textContent = SEVERITIES[finding.severity] || String(finding.severity || "info");
  tagStrip.append(sevBadge);
  appendClassificationTags(tagStrip, {
    owaspApi: finding.owasp_api,
    cwe: finding.cwe,
  });

  const metadata = document.createElement("p");
  const targetBits = [
    finding.method || "",
    finding.target_url || "",
    finding.field ? `поле ${finding.field}` : "",
  ].filter(Boolean);
  const sevText = SEVERITIES[finding.severity] || String(finding.severity || "info");
  const sourceText = SOURCES[finding.source] || String(finding.source || "unknown");
  metadata.textContent = `${sevText} · ${sourceText} · ${finding.rule || "UNKNOWN"}${
    targetBits.length ? ` · ${targetBits.join(" ")}` : ""
  }`;
  const evidence = document.createElement("p");
  evidence.className = "assessment-finding-evidence";
  evidence.textContent = finding.evidence || "";
  const recommendation = document.createElement("p");
  recommendation.textContent = finding.recommendation || "";
  recommendation.hidden = !finding.recommendation;

  const controls = document.createElement("div");
  controls.className = "assessment-actions assessment-finding-controls";

  const label = document.createElement("label");
  label.className = "assessment-actions assessment-finding-status";
  label.textContent = "Повторная проверка";
  const status = document.createElement("select");
  status.className = "select-input";
  status.setAttribute("aria-label", `Повторная проверка: ${finding.title || finding.rule || "Находка"}`);
  status.append(...Object.entries(STATUSES).map(([value, name]) => new Option(name, value)));
  status.value = STATUSES[finding.status] ? finding.status : "open";
  status.addEventListener("change", () => onStatusChange?.(finding, status.value));
  label.append(status);

  const deleteBtn = document.createElement("button");
  deleteBtn.type = "button";
  deleteBtn.className = "btn btn-danger-outline btn-xs assessment-finding-delete";
  deleteBtn.textContent = "Удалить";
  deleteBtn.setAttribute("aria-label", `Удалить находку: ${finding.title || finding.rule || "Находка"}`);
  deleteBtn.addEventListener("click", () => onDeleteFinding?.(finding, index, deleteBtn));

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
    retest.addEventListener("click", () => onRetestFinding?.(finding, formName));
    controls.append(retest);
  }
  controls.append(label, deleteBtn);
  row.append(title, tagStrip, metadata, evidence, recommendation, controls);
  return row;
}

/**
 * Render the complete active asset view (controls, severity summary/filters, findings, and check history).
 * @param {object} params
 */
export function renderAssessmentReportView({
  el,
  dateFormat,
  report,
  assetId,
  filters,
  hasReportData,
  assessmentBusy,
  callbacks,
}) {
  const assetSelect = el("asset");
  const kindSelect = el("kind");
  const severityFilterEl = el("severity-filter");
  const owaspFilterEl = el("owasp-filter");
  const sourceFilterEl = el("source-filter");
  const statusFilterEl = el("status-filter");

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
  el("export").disabled = !hasReportData;
  el("export-sarif").disabled = !hasReportData;
  el("export-html").disabled = !hasReportData;
  el("reset-draft").disabled = !hasReportData;
  el("format").textContent = CHECKS[kindSelect.value]?.[1] || "";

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
      badge.className = SEVERITY_BADGES[sev] || "badge badge-neutral";
      badge.textContent = `${SEVERITIES[sev]}: ${counts[sev]}`;
      return badge;
    });
  el("severity-summary").replaceChildren(...summaryBadges);
  el("severity-bar").hidden = allFindings.length === 0;
  if (severityFilterEl) severityFilterEl.value = filters.severity;
  if (owaspFilterEl) {
    const owaspTags = [...new Set(allFindings.map((item) => item.owasp_api).filter(Boolean))].sort((a, b) => {
      const na = Number((a.match(/^API(\d+)/i) || [])[1] || 999);
      const nb = Number((b.match(/^API(\d+)/i) || [])[1] || 999);
      return na !== nb ? na - nb : a.localeCompare(b);
    });
    if (filters.owasp !== "all" && !owaspTags.includes(filters.owasp)) {
      filters.owasp = "all";
    }
    owaspFilterEl.replaceChildren(
      new Option("Все", "all"),
      ...owaspTags.map((tag) => new Option(tag, tag))
    );
    owaspFilterEl.value = filters.owasp;
  }
  if (sourceFilterEl) sourceFilterEl.value = filters.source;
  if (statusFilterEl) statusFilterEl.value = filters.status;

  const visibleFindings = allFindings.filter((item) => {
    if (filters.severity !== "all" && item.severity !== filters.severity) return false;
    if (filters.owasp !== "all" && item.owasp_api !== filters.owasp) return false;
    if (filters.source !== "all" && item.source !== filters.source) return false;
    if (filters.status !== "all" && item.status !== filters.status) return false;
    return true;
  });

  el("findings").replaceChildren(
    ...visibleFindings.map((finding, index) =>
      buildFindingRowElement(finding, {
        index,
        assessmentBusy,
        onStatusChange: callbacks.onStatusChange,
        onDeleteFinding: callbacks.onDeleteFinding,
        onRetestFinding: callbacks.onRetestFinding,
      })
    )
  );
  el("findings-empty").hidden = visibleFindings.length > 0;
  const hasActiveFilters =
    filters.severity !== "all" ||
    filters.owasp !== "all" ||
    filters.source !== "all" ||
    filters.status !== "all";
  el("findings-empty").textContent = !asset
    ? "Сначала добавьте актив."
    : allFindings.length === 0
      ? "Находок пока нет."
      : hasActiveFilters
        ? "По выбранным фильтрам находок нет."
        : "Находок пока нет.";

  const checks = report.checks.filter((item) => item.assetId === assetId).reverse();
  el("history").replaceChildren(
    ...checks.map(({ kind, count, at, summary, outcomes = [], method, comparison, spec_summary }) => {
      const row = document.createElement("li");
      row.className = "assessment-outcome-item";
      const head = document.createElement("div");
      head.className = "assessment-history-head";
      const whenLabel = formatAssessmentTimestamp(dateFormat, at);
      const kindLabel = CHECKS[kind]?.[0] || String(kind || "Проверка");
      const safeCount = Number.isInteger(count) ? count : 0;
      head.textContent = `${whenLabel} · ${kindLabel}${method ? ` · ${method}` : ""} · Срабатываний: ${safeCount}${summary ? ` · ${summary}` : ""}`;
      row.append(head);

      const safeOutcomes = Array.isArray(outcomes) ? outcomes : [];
      const hasSubRows =
        safeOutcomes.length > 0 ||
        (Array.isArray(comparison) && comparison.length > 0) ||
        Boolean(spec_summary);
      if (hasSubRows) {
        const details = document.createElement("ul");
        details.className = "assessment-outcome-list";
        for (const result of safeOutcomes) {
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
    })
  );
  el("history-empty").hidden = checks.length > 0;
}
